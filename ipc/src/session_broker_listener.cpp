#include "smithos/ipc/session_broker_listener.hpp"

#include <cerrno>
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

bool secureDirectory(int fd, uid_t expectedUid) {
    struct stat status {};
    return fstat(fd, &status) == 0 && S_ISDIR(status.st_mode) &&
           status.st_uid == expectedUid && (status.st_mode & 0077) == 0;
}
} // namespace

Result<ListenerSocket> createUserSessionListener(
    const std::string& runtimeDirectory, uid_t expectedUid, int backlog) {
    if (expectedUid == 0 || geteuid() == 0 || geteuid() != expectedUid)
        return permissionError("session broker must run as its non-root runtime-directory owner");
    if (runtimeDirectory.empty() || runtimeDirectory.front() != '/' ||
        runtimeDirectory.size() >= 4000 || backlog < 1 || backlog > 128)
        return SmithError(ErrorCategory::InvalidArgument, 0, "invalid runtime directory or listener backlog");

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
    int privateFd = openat(runtimeFd, "smithos", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    close(runtimeFd);
    if (privateFd < 0) return systemError("could not open private SmithOS runtime directory");
    if (!secureDirectory(privateFd, expectedUid)) {
        close(privateFd);
        return permissionError("private SmithOS runtime directory has unsafe ownership or permissions");
    }

    struct stat existing {};
    if (fstatat(privateFd, "session-broker.sock", &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        close(privateFd);
        return SmithError(ErrorCategory::Ipc, EADDRINUSE, "session broker socket path already exists");
    }
    if (errno != ENOENT) {
        close(privateFd);
        return systemError("could not inspect session broker socket path");
    }

    const std::string socketPath = runtimeDirectory + "/smithos/session-broker.sock";
    if (socketPath.size() >= sizeof(((sockaddr_un*)nullptr)->sun_path)) {
        close(privateFd);
        return SmithError(ErrorCategory::InvalidArgument, ENAMETOOLONG, "session broker socket path is too long");
    }

    int socketFd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (socketFd < 0) {
        close(privateFd);
        return systemError("could not create session broker socket");
    }

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    if (bind(socketFd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        const int saved = errno;
        close(socketFd);
        close(privateFd);
        errno = saved;
        return systemError("could not bind session broker socket");
    }

    struct stat socketStatus {};
    if (fstatat(privateFd, "session-broker.sock", &socketStatus, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISSOCK(socketStatus.st_mode) || socketStatus.st_uid != expectedUid ||
        fchmodat(privateFd, "session-broker.sock", 0600, 0) != 0 ||
        listen(socketFd, backlog) != 0) {
        const int saved = errno == 0 ? EPERM : errno;
        unlinkat(privateFd, "session-broker.sock", 0);
        close(socketFd);
        close(privateFd);
        errno = saved;
        return systemError("could not secure or listen on session broker socket");
    }

    ListenerSocket listener{socketFd, socketPath, socketStatus.st_dev, socketStatus.st_ino};
    close(privateFd);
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
    } else if (errno != ENOENT && closeError == 0) {
        closeError = errno;
    }
    listener.path.clear();
    if (closeError != 0)
        return Result<void>(SmithError(ErrorCategory::Ipc, closeError, "failed to close session broker listener cleanly"));
    return Result<void>();
}

} // namespace smithos::ipc::session_broker
