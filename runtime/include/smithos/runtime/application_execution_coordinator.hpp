#pragma once

#include <cstdint>
#include <list>
#include <unordered_map>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "smithos/runtime/application_registry.hpp"
#include "smithos/ipc/dbus.hpp"

namespace smithos::runtime {

struct ApprovedLaunchSubmission {
    std::string approvalRequestId;
};

// Production adapters must submit through SecurityRuntime's registered
// context-approved application.launch operation. They must not execute
// desktop Exec data or call the session broker directly.
class IApprovedApplicationLauncher {
public:
    virtual ~IApprovedApplicationLauncher() = default;
    virtual smithos::core::Result<ApprovedLaunchSubmission> requestLaunch(
        const ApplicationLaunchRequest& request,
        const smithos::ipc::DBusCallContext& verifiedRequester) = 0;
};

class ApplicationExecutionCoordinator {
public:
    static constexpr std::size_t kMaximumTrackedExecutions = 10000;
    static constexpr std::size_t kMaximumApprovalIdBytes = 256;

    ApplicationExecutionCoordinator(
        ApplicationRegistry& registry, IApprovedApplicationLauncher& launcher);

    // Creates a pending record and requests approval. The supplied caller
    // context must originate from the D-Bus daemon, never from client fields.
    smithos::core::Result<ApplicationExecutionHandle> requestLaunch(
        const ApplicationLaunchRequest& request,
        const smithos::ipc::DBusCallContext& verifiedRequester);

    smithos::core::Result<ApplicationExecutionHandle> markStarting(
        std::uint64_t executionId, std::uint32_t brokerRequestId);
    smithos::core::Result<ApplicationExecutionHandle> markStarting(
        std::uint64_t executionId, std::uint32_t brokerRequestId,
        ProcessIncarnation process);
    smithos::core::Result<ApplicationExecutionHandle> markRunning(
        std::uint64_t executionId, ProcessIncarnation process);
    smithos::core::Result<ApplicationExecutionHandle> markRunning(
        std::uint64_t executionId, std::uint32_t brokerRequestId,
        ProcessIncarnation process);
    // Decodes the private three-field receipt produced by the trusted
    // application.launch executor: broker request ID, PID, start-time ticks.
    smithos::core::Result<ApplicationExecutionHandle> applyLaunchReceipt(
        std::uint64_t executionId,
        const std::vector<smithos::ipc::DBusValue>& receipt);
    smithos::core::Result<ApplicationExecutionHandle> markFailed(
        std::uint64_t executionId);
    smithos::core::Result<ApplicationExecutionHandle> markStopPending(
        std::uint64_t executionId);
    smithos::core::Result<ApplicationExecutionHandle> markExited(
        std::uint64_t executionId);
    // Closes an execution only if its currently tracked process incarnation
    // still matches the exact PID + kernel start-time observation.
    smithos::core::Result<ApplicationExecutionHandle> markExitedIfSameProcess(
        std::uint64_t executionId, ProcessIncarnation expected);

    smithos::core::Result<ApplicationExecutionHandle> find(
        std::uint64_t executionId) const;
    // Resolves the opaque approval ID returned by the trusted launcher. A
    // duplicate match is treated as an integrity error, never guessed.
    smithos::core::Result<ApplicationExecutionHandle> findByApprovalRequestId(
        const std::string& approvalRequestId) const;
    // Marks a still-pending launch failed after its exact approval is denied,
    // expires, or cannot be executed. Never changes an already-running record.
    smithos::core::Result<ApplicationExecutionHandle> markFailedByApprovalRequestId(
        const std::string& approvalRequestId);
    // Records denial/expiry even if it races ahead of requestLaunch() binding
    // the newly-created approval ID to its execution record.
    smithos::core::Result<void> reconcileApprovalFailureByRequestId(
        const std::string& approvalRequestId);
    std::vector<ApplicationExecutionHandle> snapshot() const;

private:
    smithos::core::Result<ApplicationExecutionHandle> transition(
        std::uint64_t executionId, ApplicationExecutionState next);

    ApplicationRegistry& registry_;
    IApprovedApplicationLauncher& launcher_;
    mutable std::mutex mutex_;
    std::map<std::uint64_t, ApplicationExecutionHandle> executions_;
    // Bounded tombstones close the narrow race where a decision/expiry event
    // arrives before the launcher returns the approval ID to requestLaunch().
    std::list<std::string> earlyApprovalFailuresOrder_;
    std::unordered_map<std::string, std::list<std::string>::iterator>
        earlyApprovalFailures_;
    std::uint64_t nextExecutionId_ = 1;
};

} // namespace smithos::runtime
