#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/signalfd.h>
#include <unistd.h>

#include "smithos/core/logging.hpp"
#include "smithos/ipc/logind_session.hpp"
#include "smithos/ipc/session_broker_listener.hpp"
#include "smithos/ipc/session_broker_server.hpp"

int main() {
    using namespace smithos::ipc;
    using namespace smithos::ipc::session_broker;

    if (geteuid() == 0 || getuid() != geteuid()) {
        SMITHOS_CRITICAL("session-broker", "refusing root or mismatched real/effective identity");
        return 1;
    }

    // Prove this broker process belongs to one active local graphical logind
    // session. Never accept a session ID or runtime path from its environment.
    auto session = resolveGraphicalSession(getpid(), geteuid());
    if (!session.ok()) {
        SMITHOS_CRITICAL("session-broker", "cannot prove broker graphical session: " +
                         session.error().message());
        return 1;
    }
    const char* runtimeEnv = std::getenv("XDG_RUNTIME_DIR");
    if (!runtimeEnv || session.value().runtimePath != runtimeEnv) {
        SMITHOS_CRITICAL("session-broker", "environment runtime directory does not match verified logind runtime");
        return 1;
    }

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &signals, nullptr) != 0) {
        SMITHOS_CRITICAL("session-broker", std::string("could not block shutdown signals: ") + std::strerror(errno));
        return 1;
    }
    const int signalFd = signalfd(-1, &signals, SFD_CLOEXEC | SFD_NONBLOCK);
    if (signalFd < 0) {
        SMITHOS_CRITICAL("session-broker", std::string("could not create signal descriptor: ") + std::strerror(errno));
        return 1;
    }

    auto listener = createUserSessionListener(
        session.value().runtimePath, session.value().sessionId, geteuid());
    if (!listener.ok()) {
        SMITHOS_CRITICAL("session-broker", "could not create session-bound listener: " +
                         listener.error().message());
        close(signalFd);
        return 1;
    }
    SMITHOS_INFO("session-broker", "session-bound launch broker listening for logind session " +
                 session.value().sessionId);

    auto result = runSessionBroker(listener.value().descriptor, 0, signalFd);
    auto cleanup = closeUserSessionListener(listener.value());
    close(signalFd);
    if (!result.ok()) {
        SMITHOS_ERROR("session-broker", "broker stopped: " + result.error().message());
        return 1;
    }
    if (!cleanup.ok()) {
        SMITHOS_ERROR("session-broker", "listener cleanup failed: " + cleanup.error().message());
        return 1;
    }
    return 0;
}
