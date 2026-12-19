#include "smithos/ipc/session_broker_listener.hpp"

#include <cerrno>
#include <cctype>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace smithos::ipc::session_broker {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

SmithError systemError(const char* message) {
    return SmithError(ErrorCategory::Ipc, errno, message);
}
SmithError permissionError(const char* message) {
    return SmithError(ErrorCategory::Permission, 0, message);
}
bool secureDirectory(int fd, uid_t uid) {
    struct stat st {};
    return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == uid && (st.st_mode & 0077) == 0;
}
bool validSessionId(const std::string& id) {
    if (id.empty() || id.size() > 128) return false;
    for (unsigned char c : id)
        if (!std::isalnum(c) && c != '_' && c != '-') return false;
    return true;
}
} // namespace

Result<ListenerSocket> createUserSessionListener(
    const std::string& runtimeDirectory, const std::string& sessionId,
    uid_t expectedUid, int backlog) {
    if (expectedUid == 0 || geteuid() == 0 || geteuid() != expectedUid)
        return permissionError("session broker must run as its non-root runtime-directory owner");
    if (runtimeDirectory.empty() || runtimeDirectory.front() != '/' ||
        runtimeDirectory.size() >= 3500 || !validSessionId(sessionId) ||
        backlog < 1 || backlog > 128)
        return SmithError(ErrorCategory::InvalidArgument, 0, "invalid runtime directory, session ID, or backlog");

    int runtimeFd = open(runtimeDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (runtimeFd < 0) return systemError("could not open user runtime directory");
    if (!secureDirectory(runtimeFd, expectedUid)) {
        close(runtimeFd);
        return permissionError("user runtime directory has unsafe ownership or permissions");
    }

    if (mkdirat(runtimeFd, "smithos", 0700) != 0 && errno != EEXIST) {
        close(runtimeFd);
        return systemError("could not create private SmithOS runtime directory");
    }
    int smithosFd = openat(runtimeFd, "smithos", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    close(runtimeFd);
    if (smithosFd < 0) return systemError("could not open private SmithOS runtime directory");
    if (!secureDirectory(smithosFd, expectedUid)) {
        close(smithosFd);
        return permissionError("private SmithOS runtime directory is unsafe");
    }

    if (mkdirat(smithosFd, "sessions", 0700) != 0 && errno != EEXIST) {
        close(smithosFd);
        return systemError("could not create session registry directory");
    }
    int sessionsFd = openat(smithosFd, "sessions", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    close(smithosFd);
    if (sessionsFd < 0) return systemError("could not open session registry directory");
    if (!secureDirectory(sessionsFd, expectedUid)) {
        close(sessionsFd);
        return permissionError("session registry directory is unsafe");
    }

    if (mkdirat(sessionsFd, sessionId.c_str(), 0700) != 0 && errno != EEXIST) {
        close(sessionsFd);
        return systemError("could not create session-specific broker directory");
    }
    int sessionFd = openat(sessionsFd, sessionId.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    close(sessionsFd);
    if (sessionFd < 0) return systemError("could not open session-specific broker directory");
    if (!secureDirectory(sessionFd, expectedUid)) {
        close(sessionFd);
        return permissionError("session-specific broker directory is unsafe");
    }

    const std::string socketPath = runtimeDirectory + "/smithos/sessions/" + sessionId + "/broker.sock";
    struct stat existing {};
    if (fstatat(sessionFd, "broker.sock", &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        // A crashed broker leaves its filesystem socket behind. The session
        // supervisor must be able to recover, but it must never unlink a live
        // listener or an endpoint with unexpected ownership/permissions.
        if (!S_ISSOCK(existing.st_mode) || existing.st_uid != expectedUid ||
            (existing.st_mode & 0777) != 0600) {
            close(sessionFd);
            return SmithError(ErrorCategory::Permission, EACCES,
                "existing session broker endpoint is not a safe owned socket");
        }
        if (socketPath.size() >= sizeof(((sockaddr_un*)nullptr)->sun_path)) {
            close(sessionFd);
            return SmithError(ErrorCategory::InvalidArgument, ENAMETOOLONG,
                "session broker socket path is too long");
        }
        const int probe = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (probe < 0) {
            close(sessionFd);
            return systemError("could not probe existing session broker socket");
        }
        sockaddr_un probeAddress {};
        probeAddress.sun_family = AF_UNIX;
        std::memcpy(probeAddress.sun_path, socketPath.c_str(), socketPath.size() + 1);
        const int connected = connect(probe,
            reinterpret_cast<const sockaddr*>(&probeAddress), sizeof(probeAddress));
        const int probeError = errno;
        close(probe);
        if (connected == 0 || (probeError != ECONNREFUSED && probeError != ENOENT)) {
            close(sessionFd);
            return SmithError(ErrorCategory::Ipc, EADDRINUSE,
                "an active or indeterminate session broker endpoint already exists");
        }

        struct stat current {};
        if (fstatat(sessionFd, "broker.sock", &current, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISSOCK(current.st_mode) || current.st_uid != expectedUid ||
            current.st_dev != existing.st_dev || current.st_ino != existing.st_ino) {
            close(sessionFd);
            return SmithError(ErrorCategory::Permission, EAGAIN,
                "stale broker socket changed during safe cleanup");
        }
        if (unlinkat(sessionFd, "broker.sock", 0) != 0) {
            close(sessionFd);
            return systemError("could not remove stale session broker socket");
        }
    } else if (errno != ENOENT) {
        close(sessionFd);
        return systemError("could not inspect session broker socket");
    }

    if (socketPath.size() >= sizeof(((sockaddr_un*)nullptr)->sun_path)) {
        close(sessionFd);
        return SmithError(ErrorCategory::InvalidArgument, ENAMETOOLONG, "session broker socket path is too long");
    }

    int socketFd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (socketFd < 0) {
        close(sessionFd);
        return systemError("could not create session broker socket");
    }
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    // AF_UNIX socket permissions are controlled by the process umask at
    // bind time. Avoid chmod-by-path after bind: a same-UID process could race
    // the pathname and make fchmodat follow a substituted symlink.
    const mode_t previousMask = umask(0177);
    const int bindResult = bind(socketFd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    const int bindError = errno;
    umask(previousMask);
    if (bindResult != 0) {
        close(socketFd);
        close(sessionFd);
        errno = bindError;
        return systemError("could not bind session broker socket");
    }

    struct stat socketStatus {};
    if (fstatat(sessionFd, "broker.sock", &socketStatus, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISSOCK(socketStatus.st_mode) || socketStatus.st_uid != expectedUid ||
        (socketStatus.st_mode & 0777) != 0600) {
        const int saved = errno == 0 ? EPERM : errno;
        struct stat current {};
        if (fstatat(sessionFd, "broker.sock", &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(current.st_mode) && current.st_uid == expectedUid &&
            current.st_dev == socketStatus.st_dev && current.st_ino == socketStatus.st_ino) {
            (void)unlinkat(sessionFd, "broker.sock", 0);
        }
        close(socketFd);
        close(sessionFd);
        errno = saved;
        return systemError("new session broker socket failed ownership or mode verification");
    }
    if (listen(socketFd, backlog) != 0) {
        const int saved = errno;
        struct stat current {};
        if (fstatat(sessionFd, "broker.sock", &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(current.st_mode) && current.st_uid == expectedUid &&
            current.st_dev == socketStatus.st_dev && current.st_ino == socketStatus.st_ino) {
            const int unlinkResult = unlinkat(sessionFd, "broker.sock", 0);
            if (unlinkResult != 0) {
                // Preserve the original listen error; cleanup is best-effort.
            }
        }
        close(socketFd);
        close(sessionFd);
        errno = saved;
        return systemError("could not listen on session broker socket");
    }

    ListenerSocket listener{socketFd, socketPath, socketStatus.st_dev, socketStatus.st_ino};
    close(sessionFd);
    return listener;
}

Result<void> closeUserSessionListener(ListenerSocket& listener) {
    int closeError = 0;
    if (listener.descriptor >= 0) {
        if (close(listener.descriptor) != 0) closeError = errno;
        listener.descriptor = -1;
    }
    struct stat current {};
    if (!listener.path.empty() && lstat(listener.path.c_str(), &current) == 0) {
        if (S_ISSOCK(current.st_mode) && current.st_dev == listener.device &&
            current.st_ino == listener.inode && current.st_uid == geteuid()) {
            if (unlink(listener.path.c_str()) != 0 && closeError == 0) closeError = errno;
        }
    } else if (errno != ENOENT && closeError == 0) closeError = errno;
    listener.path.clear();
    if (closeError != 0)
        return Result<void>(SmithError(ErrorCategory::Ipc, closeError, "failed to clean up session broker listener"));
    return Result<void>();
}
} // namespace smithos::ipc::session_broker
