#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <atomic>
#include <poll.h>
#include <string>
#include <thread>
#include <systemd/sd-login.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "smithos/core/logging.hpp"
#include "smithos/ipc/logind_session.hpp"
#include "smithos/ipc/session_broker_listener.hpp"
#include "smithos/ipc/session_broker_server.hpp"

namespace {
void requestShutdown(int descriptor) {
    const unsigned char byte = 1;
    // The pipe is nonblocking. EAGAIN means shutdown is already pending.
    ssize_t written;
    do {
        written = write(descriptor, &byte, sizeof(byte));
    } while (written < 0 && errno == EINTR);
    if (written < 0 && errno != EAGAIN) {
        // The monitor is already exiting; the accept loop also terminates on
        // shutdown-pipe descriptor errors.
    }
}

enum class SessionMonitorState { Active, Ended, Error };

SessionMonitorState inspectVerifiedSession(const std::string& expectedSession) {
    char* rawSession = nullptr;
    const int result = sd_pid_get_session(getpid(), &rawSession);
    if (result < 0 || rawSession == nullptr) {
        std::free(rawSession);
        // logind reports ENODATA/ENOENT when the process is no longer assigned
        // to a session. Other errors may be transient and should be retried.
        if (result == -ENODATA || result == -ENOENT)
            return SessionMonitorState::Ended;
        return SessionMonitorState::Error;
    }
    const std::string currentSession(rawSession);
    std::free(rawSession);
    if (currentSession != expectedSession) return SessionMonitorState::Ended;

    char* rawState = nullptr;
    const int stateResult = sd_session_get_state(expectedSession.c_str(), &rawState);
    if (stateResult < 0 || rawState == nullptr) {
        std::free(rawState);
        if (stateResult == -ENOENT) return SessionMonitorState::Ended;
        return SessionMonitorState::Error;
    }
    // Keep the broker alive while the user switches to another local session.
    // The backend independently requires the requester session to be active
    // before routing a launch. Only an explicit closing state is terminal.
    const bool active = std::strcmp(rawState, "active") == 0 ||
                        std::strcmp(rawState, "online") == 0;
    const bool ended = std::strcmp(rawState, "closing") == 0;
    std::free(rawState);
    if (active) return SessionMonitorState::Active;
    if (ended) return SessionMonitorState::Ended;
    return SessionMonitorState::Error;
}
} // namespace

int main() {
    using namespace smithos::ipc;
    using namespace smithos::ipc::session_broker;

    if (geteuid() == 0 || getuid() != geteuid() || getgid() != getegid()) {
        SMITHOS_CRITICAL("session-broker", "refusing root or mismatched real/effective UID/GID identity");
        return 1;
    }

    // Desktop applications inherit this restrictive default for files they
    // create. The listener also applies explicit ownership and mode checks.
    umask(0077);

    // Prove this broker process belongs to one active local graphical logind
    // session. Never accept a session ID or runtime path from its environment.
    auto session = resolveGraphicalSession(getpid(), geteuid());
    if (!session.ok()) {
        SMITHOS_CRITICAL("session-broker", "cannot prove broker graphical session: " +
                         session.error().message());
        return 1;
    }
    const std::string sessionId = session.value().sessionId;
    const char* runtimeEnv = std::getenv("XDG_RUNTIME_DIR");
    if (!runtimeEnv || session.value().runtimePath != runtimeEnv) {
        SMITHOS_CRITICAL("session-broker", "environment runtime directory does not match verified logind runtime");
        return 1;
    }

    // Desktop session managers may launch autostart applications with
    // inherited ignored dispositions. signalfd cannot consume ignored
    // signals, so establish explicit defaults before blocking our signals.
    struct sigaction defaultAction{};
    defaultAction.sa_handler = SIG_DFL;
    sigemptyset(&defaultAction.sa_mask);
    if (sigaction(SIGINT, &defaultAction, nullptr) != 0 ||
        sigaction(SIGTERM, &defaultAction, nullptr) != 0 ||
        sigaction(SIGCHLD, &defaultAction, nullptr) != 0) {
        SMITHOS_CRITICAL("session-broker", std::string("could not reset broker signal dispositions: ") + std::strerror(errno));
        return 1;
    }

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &signals, nullptr) != 0) {
        SMITHOS_CRITICAL("session-broker", std::string("could not block shutdown signals: ") + std::strerror(errno));
        return 1;
    }
    const int signalFd = signalfd(-1, &signals, SFD_CLOEXEC | SFD_NONBLOCK);
    if (signalFd < 0) {
        SMITHOS_CRITICAL("session-broker", std::string("could not create signal descriptor: ") + std::strerror(errno));
        return 1;
    }

    int shutdownPipe[2]{-1, -1};
    if (pipe2(shutdownPipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        SMITHOS_CRITICAL("session-broker", std::string("could not create shutdown pipe: ") + std::strerror(errno));
        close(signalFd);
        return 1;
    }

    auto listener = createUserSessionListener(
        session.value().runtimePath, sessionId, geteuid());
    if (!listener.ok()) {
        SMITHOS_CRITICAL("session-broker", "could not create session-bound listener: " +
                         listener.error().message());
        close(shutdownPipe[0]);
        close(shutdownPipe[1]);
        close(signalFd);
        return 1;
    }

    // A session-scoped autostart process must not outlive the logind session
    // that authorized its socket. Check both PID-to-session attribution and
    // the live logind state; retain the broker while this session is merely
    // inactive (e.g. fast-user-switching), but stop on logout or attribution
    // change so its listener is removed by inode-safe cleanup.
    std::atomic<bool> monitorStop{false};
    std::atomic<bool> interruptedBySignal{false};
    std::atomic<bool> sessionEnded{false};
    std::atomic<bool> monitorFailure{false};
    std::thread monitor([&] {
        while (!monitorStop.load(std::memory_order_relaxed)) {
            pollfd signal{signalFd, POLLIN, 0};
            const int ready = poll(&signal, 1, 1000);
            if (ready > 0 && (signal.revents & POLLIN)) {
                signalfd_siginfo info{};
                const ssize_t bytesRead = read(signalFd, &info, sizeof(info));
                if (bytesRead != static_cast<ssize_t>(sizeof(info))) {
                    monitorFailure.store(true, std::memory_order_relaxed);
                    SMITHOS_ERROR("session-broker", "could not read shutdown signal descriptor");
                    requestShutdown(shutdownPipe[1]);
                    return;
                }
                if (info.ssi_signo == SIGCHLD) {
                    // Desktop applications are children of this broker. Reap
                    // every exited child so long-lived sessions do not
                    // accumulate zombies. SIGCHLD may be coalesced.
                    for (;;) {
                        int childStatus = 0;
                        const pid_t reaped = waitpid(-1, &childStatus, WNOHANG);
                        if (reaped > 0) continue;
                        if (reaped < 0 && errno == EINTR) continue;
                        if (reaped < 0 && errno != ECHILD) {
                            monitorFailure.store(true, std::memory_order_relaxed);
                            SMITHOS_ERROR("session-broker", "could not reap exited application process");
                            requestShutdown(shutdownPipe[1]);
                            return;
                        }
                        break;
                    }
                    continue;
                }
                if (info.ssi_signo == SIGINT || info.ssi_signo == SIGTERM) {
                    interruptedBySignal.store(true, std::memory_order_relaxed);
                    requestShutdown(shutdownPipe[1]);
                    return;
                }
                monitorFailure.store(true, std::memory_order_relaxed);
                SMITHOS_ERROR("session-broker", "received unexpected signal through signalfd");
                requestShutdown(shutdownPipe[1]);
                return;
            }
            if (ready < 0 && errno != EINTR) {
                monitorFailure.store(true, std::memory_order_relaxed);
                SMITHOS_ERROR("session-broker", "logind monitor poll failed");
                requestShutdown(shutdownPipe[1]);
                return;
            }
            if (ready > 0 && (signal.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                monitorFailure.store(true, std::memory_order_relaxed);
                SMITHOS_ERROR("session-broker", "shutdown signal descriptor became unavailable");
                requestShutdown(shutdownPipe[1]);
                return;
            }
            const auto state = inspectVerifiedSession(sessionId);
            if (state == SessionMonitorState::Ended) {
                sessionEnded.store(true, std::memory_order_relaxed);
                SMITHOS_INFO("session-broker", "verified logind session ended; stopping broker");
                requestShutdown(shutdownPipe[1]);
                return;
            }
            if (state == SessionMonitorState::Error) {
                monitorFailure.store(true, std::memory_order_relaxed);
                SMITHOS_ERROR("session-broker", "could not verify logind session lifecycle; stopping broker for supervisor recovery");
                requestShutdown(shutdownPipe[1]);
                return;
            }
        }
    });

    SMITHOS_INFO("session-broker", "session-bound launch broker listening for logind session " + sessionId);
    auto result = runSessionBroker(listener.value().descriptor, 0, shutdownPipe[0]);

    monitorStop.store(true, std::memory_order_relaxed);
    if (monitor.joinable()) monitor.join();
    auto cleanup = closeUserSessionListener(listener.value());
    close(shutdownPipe[0]);
    close(shutdownPipe[1]);
    close(signalFd);
    if (!result.ok()) {
        SMITHOS_ERROR("session-broker", "broker stopped: " + result.error().message());
        return 1;
    }
    if (!cleanup.ok()) {
        SMITHOS_ERROR("session-broker", "listener cleanup failed: " + cleanup.error().message());
        return 1;
    }
    // A clean logind logout is terminal for this session and returns success.
    // A standalone SIGINT/SIGTERM is not proof of logout: report failure so
    // the session supervisor can restart an unexpectedly interrupted broker.
    // When the supervisor itself is stopping, its own signal trap exits after
    // terminating this child, so this nonzero status cannot trigger a restart.
    if (interruptedBySignal.load(std::memory_order_relaxed) ||
        monitorFailure.load(std::memory_order_relaxed) ||
        !sessionEnded.load(std::memory_order_relaxed)) {
        SMITHOS_INFO("session-broker", "broker stopped without confirmed logout; session supervisor may restart it");
        return 1;
    }
    SMITHOS_INFO("session-broker", "verified logind session ended; broker stopped cleanly");
    return 0;
}
