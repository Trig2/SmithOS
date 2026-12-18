#include <csignal>
#include <cerrno>
#include <cstring>
#include <string>

#include "smithos/core/backend.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/runtime/backend_composition.hpp"

namespace {

int failAndShutdown(smithos::core::Backend& backend, const char* stage,
                    const smithos::core::SmithError& error) {
    SMITHOS_CRITICAL("daemon", std::string(stage) + ": " + error.message());
    const auto cleanup = backend.shutdown();
    if (!cleanup.ok()) {
        SMITHOS_ERROR("daemon", "backend cleanup failed: " +
                                  cleanup.error().message());
    }
    return 1;
}

} // namespace

int main() {
    // Block termination signals before starting services so any worker threads
    // inherit the mask and the main thread can handle shutdown synchronously.
    sigset_t terminationSignals;
    sigemptyset(&terminationSignals);
    sigaddset(&terminationSignals, SIGINT);
    sigaddset(&terminationSignals, SIGTERM);

    if (sigprocmask(SIG_BLOCK, &terminationSignals, nullptr) != 0) {
        SMITHOS_CRITICAL("daemon",
            std::string("failed to block termination signals: ") +
            std::strerror(errno));
        return 1;
    }

    auto& backend = smithos::core::Backend::instance();

    auto registered = smithos::runtime::BackendComposition::registerDefaultServices(backend);
    if (!registered.ok()) {
        return failAndShutdown(backend, "failed to register backend services",
                                registered.error());
    }

    auto initialized = backend.initialize();
    if (!initialized.ok()) {
        return failAndShutdown(backend, "backend initialization failed",
                                initialized.error());
    }

    auto started = backend.start();
    if (!started.ok()) {
        return failAndShutdown(backend, "backend startup failed", started.error());
    }

    SMITHOS_INFO("daemon", "SmithOS backend daemon is running");

    int receivedSignal = 0;
    const int waitResult = sigwait(&terminationSignals, &receivedSignal);
    if (waitResult != 0) {
        SMITHOS_ERROR("daemon", std::string("failed waiting for termination signal: ") +
                                  std::strerror(waitResult));
        const auto cleanup = backend.shutdown();
        if (!cleanup.ok()) {
            SMITHOS_ERROR("daemon", "backend shutdown failed: " +
                                      cleanup.error().message());
        }
        return 1;
    }

    SMITHOS_INFO("daemon", "received termination signal " +
                            std::to_string(receivedSignal) + "; shutting down");

    const auto shutdown = backend.shutdown();
    if (!shutdown.ok()) {
        SMITHOS_CRITICAL("daemon", "backend shutdown failed: " +
                                    shutdown.error().message());
        return 1;
    }

    SMITHOS_INFO("daemon", "SmithOS backend daemon stopped cleanly");
    return 0;
}
