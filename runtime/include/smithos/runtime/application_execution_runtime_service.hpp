#pragma once

#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>

#include "smithos/core/service.hpp"
#include "smithos/managers/application_manager.hpp"
#include "smithos/runtime/application_catalog.hpp"
#include "smithos/runtime/application_execution_approval_observer.hpp"
#include "smithos/runtime/application_lifecycle_monitor.hpp"
#include "smithos/runtime/application_termination_controller.hpp"
#include "smithos/runtime/security_runtime_application_launcher.hpp"
#include "smithos/security/security_runtime.hpp"

namespace smithos::runtime {

// Owns the application execution graph. It is initialized after ApplicationManager
// has initialized, while its approval observers are installed during construction
// before SecurityRuntime starts.
class ApplicationExecutionRuntimeService final : public smithos::core::Service {
public:
    ApplicationExecutionRuntimeService(
        smithos::managers::ApplicationManager& applications,
        smithos::security::SecurityRuntime& security);

    smithos::core::Result<void> initialize() override;
    smithos::core::Result<void> start() override;
    smithos::core::Result<void> stop() override;
    smithos::core::Result<void> shutdown() override;
    bool isHealthy() const override;
    int startupOrder() const override { return 110; }

    ApplicationRegistry& registry() noexcept { return registry_; }
    ApplicationExecutionCoordinator& coordinator() noexcept { return coordinator_; }
    ApplicationTerminationController& terminationController() noexcept {
        return terminationController_;
    }

private:
    smithos::managers::ApplicationManager& applications_;
    smithos::security::SecurityRuntime& security_;
    ApplicationRegistry registry_;
    SecurityRuntimeApprovedApplicationLauncher launcher_;
    ApplicationExecutionCoordinator coordinator_;
    ApplicationExecutionApprovalObserver approvalObserver_;
    ProcfsProcessIncarnationProbe processProbe_;
    ApplicationLifecycleMonitor lifecycleMonitor_;
    LinuxPidfdProcessTerminator processTerminator_;
    ApplicationTerminationController terminationController_;
    smithos::core::Result<void> observerConfiguration_;
    bool initialized_ = false;
    bool running_ = false;
    std::mutex lifecycleMutex_;
    std::condition_variable lifecycleCondition_;
    bool lifecycleStopRequested_ = true;
    std::thread lifecycleThread_;
};

} // namespace smithos::runtime
