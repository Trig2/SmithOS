#include "smithos/ipc/session_broker_server.hpp"

#include <cerrno>
#include <chrono>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <spawn.h>
#include <string>
#include <vector>
#include <unistd.h>

#include "smithos/ipc/session_broker_protocol.hpp"

extern char** environ;

namespace smithos::ipc::session_broker {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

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

    // argv[0] is the executable path. No shell, PATH lookup, or caller-provided
    // environment is involved; posix_spawn receives the broker's session env.
    std::vector<char*> argv;
    argv.reserve(request.value().arguments.size() + 2);
    argv.push_back(const_cast<char*>(request.value().executable.c_str()));
    for (auto& argument : request.value().arguments)
        argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);

    pid_t child = -1;
    const int spawnError = posix_spawn(
        &child, request.value().executable.c_str(), nullptr, nullptr,
        argv.data(), environ);

    LaunchResponse response;
    response.requestId = request.value().requestId;
    if (spawnError != 0) {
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
    if (geteuid() == 0 || trustedBackendUid == 0 || geteuid() != trustedBackendUid)
        return Result<void>(SmithError(ErrorCategory::Permission, EPERM,
                          "session broker loop must run as the trusted non-root user"));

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
            close(client);
            continue;
        }

        // A trusted peer that connects but never completes a packet must not
        // pin the sequential broker loop indefinitely.
        if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &kClientIoTimeout,
                       sizeof(kClientIoTimeout)) != 0 ||
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &kClientIoTimeout,
                       sizeof(kClientIoTimeout)) != 0) {
            close(client);
            continue;
        }
        (void)handleLaunchConnection(client, trustedBackendUid);
        close(client);
    }
}

} // namespace smithos::ipc::session_broker
