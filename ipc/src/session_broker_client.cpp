#include "smithos/ipc/session_broker_client.hpp"

#include <cerrno>
#include <atomic>
#include <sys/time.h>
#include <poll.h>
#include <fcntl.h>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <cstdio>
#include <sys/stat.h>
#include <unistd.h>
#include <string>

namespace smithos::ipc::session_broker {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

SmithError denied(const std::string& message, int code = 0) {
    return SmithError(ErrorCategory::Permission, code, message);
}

bool trustedBrokerExecutable(pid_t pid) {
    // The socket lives in a user-writable runtime tree, so SO_PEERCRED and
    // session membership alone would let another same-UID process spoof it.
    // Require the installed broker image to be administrator-owned and fixed.
    char procPath[64]{};
    std::snprintf(procPath, sizeof(procPath), "/proc/%ld/exe", static_cast<long>(pid));
    char executable[4096]{};
    const ssize_t length = readlink(procPath, executable, sizeof(executable) - 1);
    if (length <= 0 || static_cast<std::size_t>(length) >= sizeof(executable) - 1)
        return false;
    executable[length] = '\0';
    if (std::string(executable) != "/usr/lib/smithos/smithos-session-broker")
        return false;
    struct stat metadata {};
    return stat(procPath, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        metadata.st_uid == 0 &&
        (metadata.st_mode & (S_ISUID | S_ISGID | 0022)) == 0;
}

bool secureDirectory(const std::string& path, uid_t owner) {
    struct stat metadata {};
    return lstat(path.c_str(), &metadata) == 0 &&
        S_ISDIR(metadata.st_mode) && !S_ISLNK(metadata.st_mode) &&
        metadata.st_uid == owner && (metadata.st_mode & 0077) == 0;
}
} // namespace

Result<int> connectToVerifiedSessionBroker(
    const VerifiedUserSession& session, uid_t expectedBackendUid) {
    if (geteuid() != expectedBackendUid || expectedBackendUid == static_cast<uid_t>(-1))
        return Result<int>(denied("session broker connection attempted by an unexpected backend identity"));
    if (session.userId == 0 || session.userId == static_cast<uid_t>(-1) ||
        session.sessionId.empty() || session.sessionId.size() > 128 ||
        (session.type != "wayland" && session.type != "x11") ||
        session.runtimePath != "/run/user/" + std::to_string(session.userId) ||
        session.runtimePath.find('\0') != std::string::npos ||
        session.sessionId.find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != std::string::npos)
        return Result<int>(denied("invalid verified session data for broker routing"));

    const std::string root = session.runtimePath + "/smithos";
    const std::string sessions = root + "/sessions";
    const std::string sessionDirectory = sessions + "/" + session.sessionId;
    const std::string socketPath = sessionDirectory + "/broker.sock";

    if (!secureDirectory(session.runtimePath, session.userId) ||
        !secureDirectory(root, session.userId) ||
        !secureDirectory(sessions, session.userId) ||
        !secureDirectory(sessionDirectory, session.userId))
        return Result<int>(denied("session broker directory ownership or permissions are unsafe", EACCES));

    if (socketPath.size() >= sizeof(((sockaddr_un*)nullptr)->sun_path))
        return Result<int>(denied("session broker socket path exceeds the Unix socket limit", ENAMETOOLONG));

    struct stat socketMetadata {};
    if (lstat(socketPath.c_str(), &socketMetadata) != 0)
        return Result<int>(denied("session broker endpoint is unavailable", errno));
    if (!S_ISSOCK(socketMetadata.st_mode) || S_ISLNK(socketMetadata.st_mode) ||
        socketMetadata.st_uid != session.userId ||
        (socketMetadata.st_mode & 0777) != 0600)
        return Result<int>(denied("session broker endpoint type, owner, or mode is unsafe", EACCES));

    const int descriptor = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (descriptor < 0)
        return Result<int>(SmithError::fromErrno(errno));

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    if (connect(descriptor, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        const int connectError = errno;
        if (connectError != EINPROGRESS && connectError != EAGAIN) {
            close(descriptor);
            return Result<int>(denied("could not connect to the verified session broker", connectError));
        }
        pollfd pending{descriptor, POLLOUT, 0};
        int ready;
        do {
            ready = poll(&pending, 1, 5000);
        } while (ready < 0 && errno == EINTR);
        if (ready <= 0 || !(pending.revents & POLLOUT) ||
            (pending.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            const int error = ready == 0 ? ETIMEDOUT : (ready < 0 ? errno : ECONNREFUSED);
            close(descriptor);
            return Result<int>(denied("timed out connecting to the verified session broker", error));
        }
        int socketError = 0;
        socklen_t socketErrorSize = sizeof(socketError);
        if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socketError, &socketErrorSize) != 0 ||
            socketError != 0) {
            const int error = socketError != 0 ? socketError : errno;
            close(descriptor);
            return Result<int>(denied("could not establish the verified session broker connection", error));
        }
    }
    const int descriptorFlags = fcntl(descriptor, F_GETFL);
    if (descriptorFlags < 0 ||
        fcntl(descriptor, F_SETFL, descriptorFlags & ~O_NONBLOCK) != 0) {
        const int error = errno;
        close(descriptor);
        return Result<int>(SmithError::fromErrno(error));
    }

    auto peer = getPeerCredentials(descriptor);
    if (!peer.ok()) {
        close(descriptor);
        return Result<int>(peer.error());
    }
    if (peer.value().userId != session.userId || peer.value().processId <= 0 ||
        !trustedBrokerExecutable(peer.value().processId)) {
        close(descriptor);
        return Result<int>(denied("session broker peer is not the administrator-installed broker executable"));
    }

    // SO_PEERCRED proves the peer UID/PID, while logind proves that the peer
    // process belongs to this exact session rather than another session of the UID.
    auto brokerSession = resolveGraphicalSession(peer.value().processId, session.userId);
    if (!brokerSession.ok() || brokerSession.value().sessionId != session.sessionId) {
        close(descriptor);
        return Result<int>(denied("session broker process is not bound to the caller's verified logind session"));
    }

    return Result<int>(descriptor);
}


Result<pid_t> requestLaunch(
    int connectedSocket, const LaunchRequest& request, int timeoutMilliseconds) {
    if (timeoutMilliseconds <= 0 || timeoutMilliseconds > 60000)
        return Result<pid_t>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
            "session broker timeout must be between 1 and 60000 milliseconds"));

    timeval timeout{};
    timeout.tv_sec = timeoutMilliseconds / 1000;
    timeout.tv_usec = (timeoutMilliseconds % 1000) * 1000;
    if (setsockopt(connectedSocket, SOL_SOCKET, SO_RCVTIMEO,
                   &timeout, sizeof(timeout)) != 0 ||
        setsockopt(connectedSocket, SOL_SOCKET, SO_SNDTIMEO,
                   &timeout, sizeof(timeout)) != 0)
        return Result<pid_t>(SmithError::fromErrno(errno));

    auto encoded = encodeLaunchRequest(request);
    if (!encoded.ok()) return Result<pid_t>(encoded.error());
    auto sent = sendPacket(connectedSocket, encoded.value());
    if (!sent.ok()) return Result<pid_t>(sent.error());

    auto packet = receivePacket(connectedSocket);
    if (!packet.ok()) return Result<pid_t>(packet.error());
    auto response = decodeLaunchResponse(packet.value());
    if (!response.ok()) return Result<pid_t>(response.error());
    if (response.value().requestId != request.requestId)
        return Result<pid_t>(SmithError(ErrorCategory::Ipc, EPROTO,
            "session broker response request identifier mismatch"));
    if (response.value().errorCode != 0)
        return Result<pid_t>(SmithError(ErrorCategory::Service,
            response.value().errorCode, "session broker could not execute the application"));
    return Result<pid_t>(static_cast<pid_t>(response.value().processId));
}

Result<pid_t> launchInVerifiedSession(
    const VerifiedUserSession& session,
    const std::string& executable,
    const std::vector<std::string>& arguments,
    uid_t expectedBackendUid,
    uint32_t* brokerRequestId) {
    static std::atomic<uint32_t> nextRequestId{1};
    uint32_t requestId = nextRequestId.fetch_add(1, std::memory_order_relaxed);
    if (requestId == 0)
        requestId = nextRequestId.fetch_add(1, std::memory_order_relaxed);

    if (brokerRequestId) *brokerRequestId = requestId;

    LaunchRequest request{requestId, executable, arguments};
    auto validated = encodeLaunchRequest(request);
    if (!validated.ok()) return Result<pid_t>(validated.error());

    auto connection = connectToVerifiedSessionBroker(session, expectedBackendUid);
    if (!connection.ok()) return Result<pid_t>(connection.error());

    auto launched = requestLaunch(connection.value(), request);
    const int savedErrno = errno;
    close(connection.value());
    errno = savedErrno;
    return launched;
}

} // namespace smithos::ipc::session_broker
