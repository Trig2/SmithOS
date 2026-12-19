#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "smithos/ipc/session_broker_server.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <spawn.h>
#include <signal.h>
#include <string>
#include <vector>
#include <unistd.h>

#include "smithos/ipc/session_broker_protocol.hpp"
#include "smithos/core/logging.hpp"

namespace smithos::ipc::session_broker {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

// Only the broker's own, trusted desktop-session environment is forwarded.
// The IPC protocol intentionally has no environment field.
Result<std::vector<std::string>> buildSessionEnvironment() {
    constexpr std::size_t kMaximumValueLength = 8192;
    constexpr std::size_t kMaximumEnvironmentBytes = 32768;
    constexpr std::array<const char*, 13> kAllowedVariables{
        "HOME",
        "USER",
        "LOGNAME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_TYPE",
        "XAUTHORITY",
        "LANG",
        "LC_ALL",
        "LC_CTYPE"
    };

    std::vector<std::string> environment;
    environment.reserve(kAllowedVariables.size() + 1);
    std::size_t totalBytes = 0;

    // A fixed PATH is provided for applications that invoke helper programs.
    environment.emplace_back("PATH=/usr/local/bin:/usr/bin:/bin");
    totalBytes = environment.back().size() + 1;

    for (const char* name : kAllowedVariables) {
        const char* value = std::getenv(name);
        if (value == nullptr || value[0] == '\0') continue;

        const std::size_t valueLength = std::char_traits<char>::length(value);
        if (valueLength > kMaximumValueLength)
            return Result<std::vector<std::string>>(SmithError(
                ErrorCategory::InvalidArgument, E2BIG,
                "session broker environment variable exceeds its size limit"));

        std::string entry(name);
        entry.push_back('=');
        entry.append(value, valueLength);
        if (entry.size() + 1 > kMaximumEnvironmentBytes - totalBytes)
            return Result<std::vector<std::string>>(SmithError(
                ErrorCategory::InvalidArgument, E2BIG,
                "session broker environment exceeds its total size limit"));

        totalBytes += entry.size() + 1;
        environment.push_back(std::move(entry));
    }

    return Result<std::vector<std::string>>(std::move(environment));
}

} // namespace

Result<void> handleLaunchConnection(int clientSocket, uid_t trustedBackendUid) {
    if (clientSocket < 0)
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EBADF,
                                       "invalid session broker client socket"));
    if (geteuid() == 0)
        return Result<void>(SmithError(ErrorCategory::Permission, EPERM,
                                       "session broker must never run as root"));

    auto peer = getPeerCredentials(clientSocket);
    if (!peer.ok()) return Result<void>(peer.error());
    if (peer.value().userId != trustedBackendUid)
        return Result<void>(SmithError(ErrorCategory::Permission, EACCES,
                                       "untrusted session broker client UID"));

    auto packet = receivePacket(clientSocket);
    if (!packet.ok()) return Result<void>(packet.error());
    auto request = decodeLaunchRequest(packet.value());
    if (!request.ok()) return Result<void>(request.error());

    auto sessionEnvironment = buildSessionEnvironment();
    if (!sessionEnvironment.ok()) return Result<void>(sessionEnvironment.error());

    std::vector<char*> environment;
    environment.reserve(sessionEnvironment.value().size() + 1);
    for (auto& entry : sessionEnvironment.value())
        environment.push_back(entry.data());
    environment.push_back(nullptr);

    // argv[0] is the executable path. No shell, PATH lookup, or client-supplied
    // arguments/environment are interpreted by a shell or inherited from IPC.
    // A fixed, root-owned helper applies no_new_privs and conservative
    // per-process rlimits before replacing itself with the requested app.
    // The application runs as the unprivileged per-session broker user.
    constexpr const char* kExecGuard = "/usr/lib/smithos/smithos-app-exec-guard";
    struct stat guardMetadata {};
    if (lstat(kExecGuard, &guardMetadata) != 0 ||
        !S_ISREG(guardMetadata.st_mode) || guardMetadata.st_uid != 0 ||
        (guardMetadata.st_mode & (S_ISUID | S_ISGID | 0022)) != 0 ||
        (guardMetadata.st_mode & 0111) == 0) {
        return Result<void>(SmithError(ErrorCategory::Permission, EACCES,
            "trusted application exec guard is missing or has unsafe ownership/mode"));
    }
    std::vector<char*> argv;
    argv.reserve(request.value().arguments.size() + 3);
    argv.push_back(const_cast<char*>(kExecGuard));
    argv.push_back(const_cast<char*>(request.value().executable.c_str()));
    for (auto& argument : request.value().arguments)
        argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);

    // Keep the standard streams, but close every other descriptor in the
    // child. The broker may hold D-Bus, audit, listener, or client descriptors;
    // none of those capabilities should leak into a launched application.
    posix_spawn_file_actions_t fileActions;
    int spawnError = posix_spawn_file_actions_init(&fileActions);
    if (spawnError != 0)
        return Result<void>(SmithError(ErrorCategory::Ipc, spawnError,
                                       "could not initialize session broker spawn actions"));

    // Give every launched application a deterministic, non-sensitive
    // working directory rather than inheriting the broker's launch context.
    spawnError = posix_spawn_file_actions_addchdir_np(&fileActions, "/");
    if (spawnError == 0)
        spawnError = posix_spawn_file_actions_addclosefrom_np(&fileActions, 3);
    if (spawnError != 0) {
        posix_spawn_file_actions_destroy(&fileActions);
        return Result<void>(SmithError(ErrorCategory::Ipc, spawnError,
                                       "could not configure application working directory and descriptors"));
    }

    // The broker blocks SIGINT/SIGTERM and consumes them through signalfd.
    // Do not leak that management signal mask into desktop applications.
    posix_spawnattr_t spawnAttributes;
    spawnError = posix_spawnattr_init(&spawnAttributes);
    if (spawnError != 0) {
        posix_spawn_file_actions_destroy(&fileActions);
        return Result<void>(SmithError(ErrorCategory::Ipc, spawnError,
            "could not initialize session broker spawn attributes"));
    }
    sigset_t childSignalMask;
    sigemptyset(&childSignalMask);
    sigset_t childDefaultSignals;
    sigemptyset(&childDefaultSignals);
    sigaddset(&childDefaultSignals, SIGINT);
    sigaddset(&childDefaultSignals, SIGTERM);
    spawnError = posix_spawnattr_setsigmask(&spawnAttributes, &childSignalMask);
    if (spawnError == 0)
        spawnError = posix_spawnattr_setsigdefault(&spawnAttributes, &childDefaultSignals);
    if (spawnError == 0)
        spawnError = posix_spawnattr_setflags(
            &spawnAttributes, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    if (spawnError != 0) {
        posix_spawnattr_destroy(&spawnAttributes);
        posix_spawn_file_actions_destroy(&fileActions);
        return Result<void>(SmithError(ErrorCategory::Ipc, spawnError,
            "could not configure application signal mask"));
    }

    pid_t child = -1;
    spawnError = posix_spawn(
        &child, kExecGuard, &fileActions, &spawnAttributes,
        argv.data(), environment.data());
    posix_spawnattr_destroy(&spawnAttributes);
    posix_spawn_file_actions_destroy(&fileActions);

    LaunchResponse response;
    response.requestId = request.value().requestId;
    if (spawnError != 0) {
        SMITHOS_WARN("session-broker", "application exec failed with errno " +
                     std::to_string(spawnError));
        response.errorCode = spawnError;
        response.processId = -1;
    } else {
        response.errorCode = 0;
        response.processId = static_cast<int32_t>(child);
    }

    auto encoded = encodeLaunchResponse(response);
    if (!encoded.ok()) return Result<void>(encoded.error());
    return sendPacket(clientSocket, encoded.value());
}


Result<void> runSessionBroker(int listenerSocket, uid_t trustedBackendUid, int shutdownFd) {
    if (listenerSocket < 0 || shutdownFd < 0)
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EBADF,
                          "session broker requires valid listener and shutdown descriptors"));
    // The broker runs as the logged-in user, while the system daemon that
    // requests launches is root. Never permit a root broker or a non-root
    // backend identity at this privileged boundary.
    if (geteuid() == 0 || trustedBackendUid != 0)
        return Result<void>(SmithError(ErrorCategory::Permission, EPERM,
                          "session broker must be unprivileged and trust only the root backend"));

    int socketType = 0;
    socklen_t socketTypeSize = sizeof(socketType);
    int accepting = 0;
    socklen_t acceptingSize = sizeof(accepting);
    if (getsockopt(listenerSocket, SOL_SOCKET, SO_TYPE, &socketType, &socketTypeSize) != 0 ||
        socketType != SOCK_SEQPACKET ||
        getsockopt(listenerSocket, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &acceptingSize) != 0 ||
        accepting == 0)
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                          "session broker requires a listening SOCK_SEQPACKET socket"));

    constexpr std::size_t kMaximumConnectionsPerMinute = 64;
    constexpr auto kRateWindow = std::chrono::minutes(1);
    constexpr auto kClientIoTimeout = timeval{5, 0};
    auto windowStart = std::chrono::steady_clock::now();
    std::size_t acceptedInWindow = 0;

    for (;;) {
        pollfd descriptors[2]{{listenerSocket, POLLIN, 0}, {shutdownFd, POLLIN, 0}};
        const int ready = poll(descriptors, 2, -1);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return Result<void>(SmithError(ErrorCategory::Ipc, errno, "session broker poll failed"));
        }
        if (descriptors[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))
            return Result<void>();
        if (descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL))
            return Result<void>(SmithError(ErrorCategory::Ipc, EIO, "session broker listener became unavailable"));
        if (!(descriptors[0].revents & POLLIN)) continue;

        const int client = accept4(listenerSocket, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED)
                continue;
            return Result<void>(SmithError(ErrorCategory::Ipc, errno, "session broker accept failed"));
        }

        const auto now = std::chrono::steady_clock::now();
        if (now - windowStart >= kRateWindow) {
            windowStart = now;
            acceptedInWindow = 0;
        }
        if (++acceptedInWindow > kMaximumConnectionsPerMinute) {
            SMITHOS_WARN("session-broker", "connection rate limit exceeded; dropping client");
            close(client);
            continue;
        }

        // A peer that connects but never completes a packet must not pin the
        // sequential broker loop indefinitely.
        if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &kClientIoTimeout,
                       sizeof(kClientIoTimeout)) != 0 ||
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &kClientIoTimeout,
                       sizeof(kClientIoTimeout)) != 0) {
            close(client);
            continue;
        }
        auto handled = handleLaunchConnection(client, trustedBackendUid);
        if (!handled.ok()) {
            // Do not log request contents or arguments.
            SMITHOS_WARN("session-broker", "launch request rejected or failed: " +
                         handled.error().message());
        }
        close(client);
    }
}

} // namespace smithos::ipc::session_broker
