#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

extern char **environ;

namespace {
bool applyLimit(int resource, rlim_t soft, rlim_t hard) {
    const rlimit limit{soft, hard};
    return setrlimit(resource, &limit) == 0;
}
}

int main(int argc, char** argv) {
    if (argc < 2 || argv[1] == nullptr || argv[1][0] != '/') {
        std::fputs("smithos-app-exec-guard: invalid executable\n", stderr);
        return 126;
    }

    // These conservative per-process limits are deliberately fixed in the
    // trusted helper. The broker protocol cannot ask the helper to weaken them.
    constexpr rlim_t kAddressSpaceBytes = 2ULL * 1024 * 1024 * 1024;
    constexpr rlim_t kCpuSeconds = 600;
    constexpr rlim_t kFileBytes = 1ULL * 1024 * 1024 * 1024;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        !applyLimit(RLIMIT_AS, kAddressSpaceBytes, kAddressSpaceBytes) ||
        !applyLimit(RLIMIT_CPU, kCpuSeconds, kCpuSeconds) ||
        !applyLimit(RLIMIT_FSIZE, kFileBytes, kFileBytes) ||
        !applyLimit(RLIMIT_CORE, 0, 0)) {
        const int error = errno;
        std::fprintf(stderr, "smithos-app-exec-guard: isolation setup failed: %d\n", error);
        return 126;
    }

    // Replace this helper with the application. argv[1] becomes argv[0];
    // arguments and the broker-controlled session environment are preserved.
    execve(argv[1], &argv[1], environ);
    const int error = errno;
    std::fprintf(stderr, "smithos-app-exec-guard: application exec failed: %d\n", error);
    return error == ENOENT ? 127 : 126;
}
