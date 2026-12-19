#include "smithos/runtime/application_execution_coordinator.hpp"

#include <limits>
#include <unistd.h>
#include <utility>

namespace smithos::runtime {
namespace {
smithos::core::SmithError coordinatorError(
    smithos::core::ErrorCategory category, const std::string& message) {
    return smithos::core::SmithError(category, 0, message);
}
}

ApplicationExecutionCoordinator::ApplicationExecutionCoordinator(
    ApplicationRegistry& registry, IApprovedApplicationLauncher& launcher)
    : registry_(registry), launcher_(launcher) {}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::requestLaunch(
    const ApplicationLaunchRequest& request,
    const smithos::ipc::DBusCallContext& requester) {
    using smithos::core::ErrorCategory;
    if (requester.sender.empty() || !requester.hasUnixUser ||
        !requester.hasUnixProcess || requester.userId == 0 ||
        requester.processId <= 1) {
        return coordinatorError(ErrorCategory::Permission,
            "launch requires a daemon-verified D-Bus sender, UID, and PID");
    }
    auto principal = requester.verifiedPrincipal();
    if (!principal.ok()) return principal.error();

    // The D-Bus dispatch layer captures this incarnation when it resolves
    // the sender. Re-check immediately before accepting the launch request so
    // a delayed/stale context cannot authorize a recycled PID.
    if (requester.processStartTimeTicks == 0) {
        return coordinatorError(ErrorCategory::Permission,
            "launch requires a verified caller process incarnation");
    }
    auto currentStartTime = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(requester.processId),
        static_cast<uid_t>(requester.userId));
    if (!currentStartTime.ok() ||
        currentStartTime.value() != requester.processStartTimeTicks) {
        return coordinatorError(ErrorCategory::Permission,
            "verified caller process incarnation is no longer current");
    }

    auto metadata = registry_.find(request.applicationId);
    if (!metadata.ok()) return metadata.error();
    if (!metadata.value().launchable) {
        return coordinatorError(ErrorCategory::Permission,
            "application is discoverable but not launchable");
    }

    ApplicationExecutionHandle handle{
        0, request.applicationId, request.correlationId,
        ApplicationExecutionState::LaunchPending, {}, 0, {}};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (executions_.size() >= kMaximumTrackedExecutions) {
            // Keep active records intact. Reclaim only the oldest terminal
            // record; map order is execution-ID order and IDs are monotonic.
            auto reclaimable = executions_.end();
            for (auto candidate = executions_.begin();
                 candidate != executions_.end(); ++candidate) {
                if (isTerminal(candidate->second.state)) {
                    reclaimable = candidate;
                    break;
                }
            }
            if (reclaimable == executions_.end()) {
                return coordinatorError(ErrorCategory::Service,
                    "application execution tracking capacity is full of active executions");
            }
            executions_.erase(reclaimable);
        }
        if (nextExecutionId_ == 0 ||
            nextExecutionId_ == std::numeric_limits<std::uint64_t>::max()) {
            return coordinatorError(ErrorCategory::Service,
                "application execution ID space is exhausted");
        }
        handle.executionId = nextExecutionId_++;
        handle.requesterUserId = requester.userId;
        executions_.emplace(handle.executionId, handle);
    }

    // Never hold the coordinator lock across security/IPC operations.
    auto submitted = launcher_.requestLaunch(request, requester);
    if (!submitted.ok()) {
        auto failed = markFailed(handle.executionId);
        if (!failed.ok()) return failed.error();
        return submitted.error();
    }
    if (submitted.value().approvalRequestId.empty() ||
        submitted.value().approvalRequestId.size() > kMaximumApprovalIdBytes) {
        auto failed = markFailed(handle.executionId);
        if (!failed.ok()) return failed.error();
        return coordinatorError(ErrorCategory::Service,
            "trusted launcher returned an invalid approval request ID");
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto found = executions_.find(handle.executionId);
        if (found == executions_.end() ||
            found->second.state != ApplicationExecutionState::LaunchPending) {
            return coordinatorError(ErrorCategory::Service,
                "execution state changed before approval request could be recorded");
        }

        // Approval IDs are the correlation key for decision/expiry events.
        // Reusing one would make those events ambiguous and could fail or
        // advance the wrong execution. Reject duplicates before publishing it.
        for (const auto& [existingId, existing] : executions_) {
            if (existingId != handle.executionId &&
                existing.approvalRequestId == submitted.value().approvalRequestId) {
                found->second.state = ApplicationExecutionState::Failed;
                return coordinatorError(ErrorCategory::Service,
                    "trusted launcher reused an approval request ID already bound to another execution");
            }
        }

        found->second.approvalRequestId = submitted.value().approvalRequestId;
        // A denial/expiry may have been observed synchronously while the
        // launcher was creating the approval request. Consume its tombstone
        // before publishing the returned handle.
        const auto earlyFailure = earlyApprovalFailures_.find(
            submitted.value().approvalRequestId);
        if (earlyFailure != earlyApprovalFailures_.end()) {
            earlyApprovalFailuresOrder_.erase(earlyFailure->second);
            earlyApprovalFailures_.erase(earlyFailure);
            if (canTransition(found->second.state, ApplicationExecutionState::Failed)) {
                found->second.state = ApplicationExecutionState::Failed;
            }
        }
        handle = found->second;
    }
    return handle;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::transition(
    std::uint64_t id, ApplicationExecutionState next) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) {
        return coordinatorError(smithos::core::ErrorCategory::NotFound,
            "application execution was not found");
    }
    if (!canTransition(found->second.state, next)) {
        return coordinatorError(smithos::core::ErrorCategory::InvalidArgument,
            "invalid application execution state transition");
    }
    found->second.state = next;
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markStarting(std::uint64_t id, std::uint32_t brokerId) {
    if (brokerId == 0) return coordinatorError(
        smithos::core::ErrorCategory::InvalidArgument,
        "broker request ID must be nonzero");
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) return coordinatorError(
        smithos::core::ErrorCategory::NotFound, "application execution was not found");
    if (!canTransition(found->second.state, ApplicationExecutionState::Starting)) {
        return coordinatorError(smithos::core::ErrorCategory::InvalidArgument,
            "invalid application execution state transition");
    }
    found->second.state = ApplicationExecutionState::Starting;
    found->second.brokerRequestId = brokerId;
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markStarting(
    std::uint64_t id, std::uint32_t brokerId, ProcessIncarnation process) {
    if (brokerId == 0 || !process.valid()) return coordinatorError(
        smithos::core::ErrorCategory::InvalidArgument,
        "broker acknowledgement requires a nonzero request ID and valid process incarnation");
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) return coordinatorError(
        smithos::core::ErrorCategory::NotFound, "application execution was not found");
    if (!canTransition(found->second.state, ApplicationExecutionState::Starting)) {
        return coordinatorError(smithos::core::ErrorCategory::InvalidArgument,
            "invalid application execution state transition");
    }
    // Publish the broker acknowledgement and exact process identity together:
    // lifecycle reconciliation must never observe Starting with a PID-only record.
    found->second.state = ApplicationExecutionState::Starting;
    found->second.brokerRequestId = brokerId;
    found->second.process = process;
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markRunning(std::uint64_t id, ProcessIncarnation process) {
    if (!process.valid()) return coordinatorError(
        smithos::core::ErrorCategory::InvalidArgument,
        "running execution requires a valid PID and kernel start-time incarnation");
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) return coordinatorError(
        smithos::core::ErrorCategory::NotFound, "application execution was not found");
    if (!canTransition(found->second.state, ApplicationExecutionState::Running)) {
        return coordinatorError(smithos::core::ErrorCategory::InvalidArgument,
            "invalid application execution state transition");
    }
    found->second.state = ApplicationExecutionState::Running;
    found->second.process = process;
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markRunning(
    std::uint64_t id, std::uint32_t brokerId, ProcessIncarnation process) {
    using smithos::core::ErrorCategory;
    if (brokerId == 0 || !process.valid()) return coordinatorError(
        ErrorCategory::InvalidArgument,
        "launch receipt requires a nonzero broker request ID and valid process incarnation");

    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) return coordinatorError(
        ErrorCategory::NotFound, "application execution was not found");

    // A completed broker receipt represents both acknowledgement and process
    // creation. Validate the normal LaunchPending -> Starting -> Running path,
    // then publish its final state and all identity fields under one lock.
    if (!canTransition(found->second.state, ApplicationExecutionState::Starting) ||
        !canTransition(ApplicationExecutionState::Starting,
                       ApplicationExecutionState::Running)) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "invalid application execution state transition for launch receipt");
    }

    found->second.state = ApplicationExecutionState::Running;
    found->second.brokerRequestId = brokerId;
    found->second.process = process;
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::applyLaunchReceipt(
    std::uint64_t id,
    const std::vector<smithos::ipc::DBusValue>& receipt) {
    using smithos::core::ErrorCategory;
    if (receipt.size() != 3 ||
        !std::holds_alternative<std::uint32_t>(receipt[0]) ||
        !std::holds_alternative<std::int32_t>(receipt[1]) ||
        !std::holds_alternative<std::uint64_t>(receipt[2])) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "trusted application launch receipt has an invalid shape or field type");
    }

    const auto brokerRequestId = std::get<std::uint32_t>(receipt[0]);
    const auto rawPid = std::get<std::int32_t>(receipt[1]);
    const auto startTimeTicks = std::get<std::uint64_t>(receipt[2]);
    if (brokerRequestId == 0) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "trusted application launch receipt requires a nonzero broker request ID");
    }
    if (rawPid <= 1 || startTimeTicks == 0) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "trusted application launch receipt has an invalid process incarnation");
    }

    // Keep the execution record locked across owner/incarnation validation
    // and publication. This prevents concurrent state transitions or record
    // replacement from invalidating the UID we use to authenticate the receipt.
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) {
        return coordinatorError(ErrorCategory::NotFound,
            "application execution was not found");
    }
    if (found->second.requesterUserId == 0) {
        return coordinatorError(ErrorCategory::Permission,
            "execution record is missing its verified requester UID");
    }
    if (!canTransition(found->second.state, ApplicationExecutionState::Starting) ||
        !canTransition(ApplicationExecutionState::Starting,
                       ApplicationExecutionState::Running)) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "invalid application execution state transition for launch receipt");
    }

    auto observedStartTime = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(rawPid),
        static_cast<uid_t>(found->second.requesterUserId));
    if (!observedStartTime.ok() || observedStartTime.value() != startTimeTicks) {
        return coordinatorError(ErrorCategory::Permission,
            "launch receipt process identity does not match the live process owner and incarnation");
    }

    // Publish receipt and process identity atomically after verification.
    found->second.state = ApplicationExecutionState::Running;
    found->second.brokerRequestId = brokerRequestId;
    found->second.process = ProcessIncarnation{
        static_cast<pid_t>(rawPid), startTimeTicks};
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markFailed(std::uint64_t id) {
    return transition(id, ApplicationExecutionState::Failed);
}
smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markStopPending(std::uint64_t id) {
    return transition(id, ApplicationExecutionState::StopPending);
}
smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markExited(std::uint64_t id) {
    return transition(id, ApplicationExecutionState::Exited);
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markExitedIfSameProcess(
    std::uint64_t id, ProcessIncarnation expected) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) return coordinatorError(
        smithos::core::ErrorCategory::NotFound,
        "application execution was not found");
    if (!expected.valid() || found->second.process.pid != expected.pid ||
        found->second.process.startTimeTicks != expected.startTimeTicks) {
        return coordinatorError(smithos::core::ErrorCategory::InvalidArgument,
            "process incarnation changed before lifecycle reconciliation");
    }
    if (!canTransition(found->second.state, ApplicationExecutionState::Exited)) {
        return coordinatorError(smithos::core::ErrorCategory::InvalidArgument,
            "execution is no longer eligible for exit reconciliation");
    }
    found->second.state = ApplicationExecutionState::Exited;
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::find(std::uint64_t id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = executions_.find(id);
    if (found == executions_.end()) return coordinatorError(
        smithos::core::ErrorCategory::NotFound,
        "application execution was not found");
    return found->second;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::findByApprovalRequestId(
    const std::string& approvalRequestId) const {
    using smithos::core::ErrorCategory;
    if (approvalRequestId.empty() ||
        approvalRequestId.size() > kMaximumApprovalIdBytes) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "approval request ID is empty or exceeds the supported limit");
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const ApplicationExecutionHandle* match = nullptr;
    for (const auto& [id, handle] : executions_) {
        if (handle.approvalRequestId != approvalRequestId) continue;
        if (match) {
            return coordinatorError(ErrorCategory::Service,
                "approval request ID is bound to multiple execution records");
        }
        match = &handle;
    }
    if (!match) {
        return coordinatorError(ErrorCategory::NotFound,
            "no application execution is bound to the approval request ID");
    }
    return *match;
}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::markFailedByApprovalRequestId(
    const std::string& approvalRequestId) {
    using smithos::core::ErrorCategory;
    if (approvalRequestId.empty() ||
        approvalRequestId.size() > kMaximumApprovalIdBytes) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "approval request ID is empty or exceeds the supported limit");
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto match = executions_.end();
    for (auto candidate = executions_.begin();
         candidate != executions_.end(); ++candidate) {
        if (candidate->second.approvalRequestId != approvalRequestId) continue;
        if (match != executions_.end()) {
            return coordinatorError(ErrorCategory::Service,
                "approval request ID is bound to multiple execution records");
        }
        match = candidate;
    }
    if (match == executions_.end()) {
        return coordinatorError(ErrorCategory::NotFound,
            "no application execution is bound to the approval request ID");
    }
    // Approval denial/expiry is authoritative only before execution has
    // advanced beyond the approval-pending phase. Once the broker has begun
    // or a process is running, a delayed approval event must not terminate it.
    if (match->second.state != ApplicationExecutionState::LaunchPending) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "approval failure cannot change an execution that has already advanced");
    }

    match->second.state = ApplicationExecutionState::Failed;
    return match->second;
}

smithos::core::Result<void>
ApplicationExecutionCoordinator::reconcileApprovalFailureByRequestId(
    const std::string& approvalRequestId) {
    using smithos::core::ErrorCategory;
    if (approvalRequestId.empty() ||
        approvalRequestId.size() > kMaximumApprovalIdBytes) {
        return coordinatorError(ErrorCategory::InvalidArgument,
            "approval request ID is empty or exceeds the supported limit");
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto match = executions_.end();
    for (auto candidate = executions_.begin();
         candidate != executions_.end(); ++candidate) {
        if (candidate->second.approvalRequestId != approvalRequestId) continue;
        if (match != executions_.end()) {
            return coordinatorError(ErrorCategory::Service,
                "approval request ID is bound to multiple execution records");
        }
        match = candidate;
    }
    if (match != executions_.end()) {
        if (match->second.state == ApplicationExecutionState::LaunchPending) {
            match->second.state = ApplicationExecutionState::Failed;
        }
        // A late duplicate or delayed event cannot regress Starting/Running.
        return {};
    }

    if (earlyApprovalFailures_.find(approvalRequestId) != earlyApprovalFailures_.end()) {
        return {};
    }
    constexpr std::size_t kMaximumEarlyApprovalFailures = 10000;
    if (earlyApprovalFailures_.size() >= kMaximumEarlyApprovalFailures) {
        return coordinatorError(ErrorCategory::Service,
            "early approval lifecycle reconciliation capacity is exhausted");
    }
    earlyApprovalFailuresOrder_.push_back(approvalRequestId);
    auto position = std::prev(earlyApprovalFailuresOrder_.end());
    earlyApprovalFailures_.emplace(approvalRequestId, position);
    return {};
}

std::vector<ApplicationExecutionHandle>
ApplicationExecutionCoordinator::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ApplicationExecutionHandle> result;
    result.reserve(executions_.size());
    for (const auto& [id, handle] : executions_) result.push_back(handle);
    return result;
}
} // namespace smithos::runtime
