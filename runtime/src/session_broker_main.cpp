#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <string>

#include <sys/signalfd.h>
#include <unistd.h>

#include "smithos/core/logging.hpp"
#include "smithos/ipc/session_broker_listener.hpp"
#include "smithos/ipc/session_broker_server.hpp"

int main() {
    using namespace smithos::ipc::session_broker;

    // This process is a per-user launch boundary. It must never be installed
    // or started with elevated credentials.
    if (geteuid() == 0 || getuid() != geteuid()) {
        SMITHOS_CRITICAL("session-broker",
            "refusing to run as root or with mismatched real/effective UID");
        return 1;
    }

    const char* runtimeDirectory = std::getenv("XDG_RUNTIME_DIR");
    if (runtimeDirectory == nullptr || runtimeDirectory[0] != '/') {
        SMITHOS_CRITICAL("session-broker",
            "XDG_RUNTIME_DIR must be an absolute path supplied by the user service manager");
        return 1;
    }

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    const int maskResult = sigprocmask(SIG_BLOCK, &signals, nullptr);
    if (maskResult != 0) {
        SMITHOS_CRITICAL("session-broker",
            std::string("could not block shutdown signals: ") + std::strerror(errno));
        return 1;
    }

    const int signalFd = signalfd(-1, &signals, SFD_CLOEXEC | SFD_NONBLOCK);
    if (signalFd < 0) {
        SMITHOS_CRITICAL("session-broker",
            std::string("could not create shutdown signal descriptor: ") + std::strerror(errno));
        return 1;
    }

    auto listener = createUserSessionListener(runtimeDirectory, geteuid());
    if (!listener.ok()) {
        SMITHOS_CRITICAL("session-broker",
            "could not create secure user-session listener: " + listener.error().message());
        close(signalFd);
        return 1;
    }

    SMITHOS_INFO("session-broker", "user-session launch broker is listening");

    // The privileged system backend is the only accepted peer. The broker
    // itself always remains under the logged-in user's UID.
    auto result = runSessionBroker(listener.value().descriptor, 0, signalFd);

    auto closeResult = closeUserSessionListener(listener.value());
    close(signalFd);

    if (!result.ok()) {
        SMITHOS_ERROR("session-broker", "broker accept loop stopped: " +
                      result.error().message());
        return 1;
    }
    if (!closeResult.ok()) {
        SMITHOS_ERROR("session-broker", "listener cleanup failed: " +
                      closeResult.error().message());
        return 1;
    }

    SMITHOS_INFO("session-broker", "user-session launch broker stopped cleanly");
    return 0;
}
