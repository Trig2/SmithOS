#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstddef>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

extern char **environ;

namespace {
constexpr int kExecStatusDescriptor = 3;

void reportFailure(int error) {
    const char* bytes = reinterpret_cast<const char*>(&error);
    std::size_t remaining = sizeof(error);
    while (remaining > 0) {
        const ssize_t written = write(kExecStatusDescriptor, bytes, remaining);
        if (written > 0) {
            bytes += written;
            remaining -= static_cast<std::size_t>(written);
        } else if (written < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

bool applyLimit(int resource, rlim_t soft, rlim_t hard) {
    const rlimit limit{soft, hard};
    return setrlimit(resource, &limit) == 0;
}
}

int main(int argc, char** argv) {
    if (argc < 2 || argv[1] == nullptr || argv[1][0] != '/') {
        reportFailure(EINVAL);
        std::fputs("smithos-app-exec-guard: invalid executable\n", stderr);
        return 126;
    }

    // These per-process limits are deliberately fixed in the trusted helper.
    // The broker protocol cannot ask the helper to weaken them. CPU quota,
    // cgroup task limits, namespaces, and private /tmp are not claimed here.
    constexpr rlim_t kAddressSpaceBytes = 8ULL * 1024 * 1024 * 1024;
    constexpr rlim_t kFileBytes = 1ULL * 1024 * 1024 * 1024;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        !applyLimit(RLIMIT_AS, kAddressSpaceBytes, kAddressSpaceBytes) ||
        !applyLimit(RLIMIT_FSIZE, kFileBytes, kFileBytes) ||
        !applyLimit(RLIMIT_CORE, 0, 0)) {
        const int error = errno;
        reportFailure(error);
        std::fprintf(stderr, "smithos-app-exec-guard: isolation setup failed: %d\n", error);
        return 126;
    }

    // Replace this helper with the application. argv[1] becomes argv[0];
    // arguments and the broker-controlled session environment are preserved.
    // The broker provides a private status pipe on descriptor 3. Mark it
    // close-on-exec immediately before exec: EOF means the application
    // replaced this helper successfully.
    const int descriptorFlags = fcntl(kExecStatusDescriptor, F_GETFD);
    if (descriptorFlags < 0 ||
        fcntl(kExecStatusDescriptor, F_SETFD, descriptorFlags | FD_CLOEXEC) != 0) {
        const int error = errno;
        reportFailure(error);
        return 126;
    }

    execve(argv[1], &argv[1], environ);
    const int error = errno;
    reportFailure(error);
    std::fprintf(stderr, "smithos-app-exec-guard: application exec failed: %d\n", error);
    return error == ENOENT ? 127 : 126;
}
