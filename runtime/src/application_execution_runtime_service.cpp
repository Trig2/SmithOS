#include "smithos/runtime/application_execution_runtime_service.hpp"
#include "smithos/runtime/application_runtime_types.hpp"

#include <chrono>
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
    applications_.setExecutionLaunchHandler(
        [this](const std::string& rawApplicationId,
               const std::string& rawCorrelationId,
               const smithos::ipc::DBusCallContext& caller)
            -> smithos::core::Result<std::uint64_t> {
            auto applicationId = ApplicationId::parse(rawApplicationId);
            if (!applicationId.ok()) return applicationId.error();
            auto correlationId = LaunchCorrelationId::parse(rawCorrelationId);
            if (!correlationId.ok()) return correlationId.error();
            ApplicationLaunchRequest request{
                std::move(applicationId.value()), std::move(correlationId.value())};
            auto execution = coordinator_.requestLaunch(request, caller);
            if (!execution.ok()) return execution.error();
            return execution.value().executionId;
        });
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
    auto failure = security_.setApprovedExecutionFailureObserver(
        [this](const std::string& operation, const std::string& approvalId,
               const std::string&) -> smithos::core::Result<void> {
            if (operation != "application.launch") return {};
            auto failed = coordinator_.markFailedByApprovalRequestId(approvalId);
            if (!failed.ok()) return failed.error();
            return {};
        });
    if (!failure.ok()) {
        observerConfiguration_ = failure;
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
    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        lifecycleStopRequested_ = false;
    }
    try {
        lifecycleThread_ = std::thread([this] {
            std::unique_lock<std::mutex> lock(lifecycleMutex_);
            while (!lifecycleCondition_.wait_for(
                lock, std::chrono::seconds(1),
                [this] { return lifecycleStopRequested_; })) {
                lock.unlock();
                (void)lifecycleMonitor_.reconcile();
                lock.lock();
            }
        });
    } catch (const std::exception&) {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        lifecycleStopRequested_ = true;
        return smithos::core::SmithError(
            smithos::core::ErrorCategory::Service, 0,
            "failed to start application lifecycle reconciliation worker");
    }
    running_ = true;
    setState(smithos::core::ServiceState::Running);
    return {};
}

smithos::core::Result<void> ApplicationExecutionRuntimeService::stop() {
    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        lifecycleStopRequested_ = true;
    }
    lifecycleCondition_.notify_all();
    if (lifecycleThread_.joinable()) lifecycleThread_.join();
    running_ = false;
    setState(smithos::core::ServiceState::Stopped);
    return {};
}

smithos::core::Result<void> ApplicationExecutionRuntimeService::shutdown() {
    (void)stop();
    initialized_ = false;
    setState(smithos::core::ServiceState::Stopped);
    return {};
}

bool ApplicationExecutionRuntimeService::isHealthy() const {
    return initialized_ && running_ && security_.isHealthy();
}

} // namespace smithos::runtime
