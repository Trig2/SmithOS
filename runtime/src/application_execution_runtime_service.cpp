#include "smithos/runtime/application_execution_runtime_service.hpp"
#include "smithos/runtime/application_runtime_types.hpp"

#include <chrono>
#include <utility>
#include <unistd.h>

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

    applications_.setExecutionQueryHandler(
        [this](std::uint64_t executionId,
               const smithos::ipc::DBusCallContext& caller)
            -> smithos::core::Result<std::vector<smithos::ipc::DBusValue>> {
            using smithos::core::ErrorCategory;
            using smithos::core::SmithError;
            if (caller.sender.empty() || !caller.hasUnixUser ||
                !caller.hasUnixProcess || caller.userId == 0 ||
                caller.processId <= 1 || caller.processStartTimeTicks == 0) {
                return SmithError(ErrorCategory::Permission, 0,
                    "execution status requires a verified caller process incarnation");
            }
            auto principal = caller.verifiedPrincipal();
            if (!principal.ok()) return principal.error();
            auto callerStart = smithos::ipc::getProcessStartTimeTicks(
                static_cast<pid_t>(caller.processId),
                static_cast<uid_t>(caller.userId));
            if (!callerStart.ok() ||
                callerStart.value() != caller.processStartTimeTicks) {
                return SmithError(ErrorCategory::Permission, 0,
                    "execution status caller process incarnation is no longer current");
            }
            auto execution = coordinator_.find(executionId);
            if (!execution.ok()) return execution.error();
            if (execution.value().requesterUserId != caller.userId) {
                return SmithError(ErrorCategory::Permission, 0,
                    "only the original requesting user may inspect this execution");
            }
            const auto& handle = execution.value();
            return std::vector<smithos::ipc::DBusValue>{
                static_cast<std::uint64_t>(handle.executionId),
                handle.applicationId.value(),
                handle.correlationId.value(),
                static_cast<std::uint32_t>(handle.state),
                static_cast<std::uint32_t>(handle.process.pid),
                static_cast<std::uint64_t>(handle.process.startTimeTicks)};
        });

    applications_.setExecutionTerminateHandler(
        [this](std::uint64_t executionId,
               const smithos::ipc::DBusCallContext& caller)
            -> smithos::core::Result<void> {
            using smithos::core::ErrorCategory;
            using smithos::core::SmithError;
            if (caller.sender.empty() || !caller.hasUnixUser ||
                !caller.hasUnixProcess || caller.userId == 0 ||
                caller.processId <= 1 || caller.processStartTimeTicks == 0) {
                return SmithError(ErrorCategory::Permission, 0,
                    "application termination requires a verified caller process incarnation");
            }
            auto principal = caller.verifiedPrincipal();
            if (!principal.ok()) return principal.error();
            auto callerStart = smithos::ipc::getProcessStartTimeTicks(
                static_cast<pid_t>(caller.processId),
                static_cast<uid_t>(caller.userId));
            if (!callerStart.ok() ||
                callerStart.value() != caller.processStartTimeTicks) {
                return SmithError(ErrorCategory::Permission, 0,
                    "application termination caller process incarnation is no longer current");
            }

            auto execution = coordinator_.find(executionId);
            if (!execution.ok()) return execution.error();
            if (execution.value().requesterUserId != caller.userId) {
                return SmithError(ErrorCategory::Permission, 0,
                    "only the original requesting user may terminate this application execution");
            }

            auto terminated = terminationController_.terminate(executionId);
            const std::string auditDetails =
                "execution_id=" + std::to_string(executionId) +
                "; application=" + execution.value().applicationId.value() +
                "; pid=" + std::to_string(execution.value().process.pid) +
                "; process_start_ticks=" +
                    std::to_string(execution.value().process.startTimeTicks);
            auto audit = security_.auditLogger().logToolExecution(
                std::to_string(caller.userId), "applications",
                "application.terminate", auditDetails, terminated.ok(),
                terminated.ok() ? std::string{} : terminated.error().message());
            if (!audit.ok()) {
                return SmithError(ErrorCategory::Database, audit.error().code(),
                    terminated.ok()
                        ? "application termination was dispatched but its outcome could not be audited: " +
                            audit.error().message()
                        : "application termination failed and its outcome could not be audited: " +
                            audit.error().message());
            }
            if (!terminated.ok()) return terminated.error();
            return {};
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
