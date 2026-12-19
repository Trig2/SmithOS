#include "smithos/runtime/application_execution_runtime_service.hpp"

#include <utility>

namespace smithos::runtime {

ApplicationExecutionRuntimeService::ApplicationExecutionRuntimeService(
    smithos::managers::ApplicationManager& applications,
    smithos::security::SecurityRuntime& security)
    : Service("application-execution-runtime"),
      applications_(applications),
      security_(security),
      launcher_(security_),
      coordinator_(registry_, launcher_),
      approvalObserver_(coordinator_),
      lifecycleMonitor_(coordinator_, processProbe_),
      terminationController_(coordinator_, processTerminator_) {
    auto decision = security_.setApprovalDecisionObserver(
        approvalObserver_.decisionObserver());
    if (!decision.ok()) {
        observerConfiguration_ = decision;
        return;
    }
    auto expiration = security_.setApprovalExpirationObserver(
        approvalObserver_.expirationObserver());
    if (!expiration.ok()) {
        observerConfiguration_ = expiration;
        return;
    }
    observerConfiguration_ = security_.setApprovedExecutionResultObserver(
        [this](const std::string& approvalId,
               const std::vector<smithos::ipc::DBusValue>& receipt)
            -> smithos::core::Result<void> {
            auto execution = coordinator_.findByApprovalRequestId(approvalId);
            if (!execution.ok()) return execution.error();
            auto reconciled = coordinator_.applyLaunchReceipt(
                execution.value().executionId, receipt);
            if (!reconciled.ok()) return reconciled.error();
            return {};
        });
}

smithos::core::Result<void>
ApplicationExecutionRuntimeService::initialize() {
    if (!observerConfiguration_.ok()) return observerConfiguration_;
    auto refreshed = refreshApplicationRegistry(applications_, registry_);
    if (!refreshed.ok()) return refreshed.error();
    initialized_ = true;
    setState(smithos::core::ServiceState::Stopped);
    return {};
}

smithos::core::Result<void> ApplicationExecutionRuntimeService::start() {
    if (!initialized_) {
        return smithos::core::SmithError(
            smithos::core::ErrorCategory::Service, 0,
            "application execution runtime must be initialized before start");
    }
    running_ = true;
    setState(smithos::core::ServiceState::Running);
    return {};
}

smithos::core::Result<void> ApplicationExecutionRuntimeService::stop() {
    running_ = false;
    setState(smithos::core::ServiceState::Stopped);
    return {};
}

smithos::core::Result<void> ApplicationExecutionRuntimeService::shutdown() {
    running_ = false;
    initialized_ = false;
    setState(smithos::core::ServiceState::Stopped);
    return {};
}

bool ApplicationExecutionRuntimeService::isHealthy() const {
    return initialized_ && running_ && security_.isHealthy();
}

} // namespace smithos::runtime
