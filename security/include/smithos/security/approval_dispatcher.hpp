#pragma once

#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "smithos/core/error.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/approval_execution_gate.hpp"
#include "smithos/security/approval_manager.hpp"

namespace smithos::security {

// Trusted bridge between an approval request and its original backend executor.
// Only backend code may register operations or invoke this dispatcher. UI/AI
// callers may provide typed arguments, but never an executor or replacement
// operation implementation.
class ApprovalDispatcher {
public:
    using Executor = std::function<smithos::core::Result<void>(
        const std::vector<smithos::ipc::DBusValue>&)>;
    using ContextExecutor = std::function<smithos::core::Result<void>(
        const smithos::ipc::DBusCallContext&,
        const std::vector<smithos::ipc::DBusValue>&,
        const std::string& approvalRequestId)>;
    using ExecutionFailureObserver = std::function<smithos::core::Result<void>(
        const std::string& operation, const std::string& approvalRequestId,
        const std::string& failureReason)>;
    using ContextResultExecutor = std::function<smithos::core::Result<std::vector<smithos::ipc::DBusValue>>(
        const smithos::ipc::DBusCallContext&,
        const std::vector<smithos::ipc::DBusValue>&,
        const std::string& approvalRequestId)>;

    ApprovalDispatcher(ApprovalManager& manager, ApprovalExecutionGate& gate);
    ApprovalDispatcher(const ApprovalDispatcher&) = delete;
    ApprovalDispatcher& operator=(const ApprovalDispatcher&) = delete;

    smithos::core::Result<void> registerOperation(
        const std::string& operation, Executor executor);
    smithos::core::Result<void> registerContextOperation(
        const std::string& operation, ContextExecutor executor);
    smithos::core::Result<void> registerContextResultOperation(
        const std::string& operation, ContextResultExecutor executor);
    void setExecutionFailureObserver(ExecutionFailureObserver observer);

    smithos::core::Result<std::string> request(
        const smithos::ipc::DBusCallContext& verifiedRequester,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& arguments,
        std::chrono::seconds lifetime = std::chrono::seconds{60});

    smithos::core::Result<std::string> request(
        const std::string& trustedRequesterPrincipal,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& arguments,
        std::chrono::seconds lifetime = std::chrono::seconds{60});

    smithos::core::Result<void> execute(
        const std::string& requestId,
        const std::string& trustedRequesterPrincipal,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& exactArguments,
        const std::string& auditUserId);

    // Executes the immutable operation and arguments stored with the request.
    // The caller supplies only the request ID; it cannot substitute arguments.
    smithos::core::Result<void> executeStored(
        const std::string& requestId,
        const std::string& trustedRequesterPrincipal,
        const std::string& auditUserId);
    // Inspects the pending operation's registered executor type without consuming it.
    smithos::core::Result<bool> storedExecutionHasResult(
        const std::string& requestId,
        const std::string& trustedRequesterPrincipal);

    // Atomically selects the stored executor type and consumes the approved
    // operation. An empty optional denotes a void executor; a value carries
    // the typed receipt. This avoids inspect-then-execute races.
    smithos::core::Result<std::optional<std::vector<smithos::ipc::DBusValue>>>
    executeStoredWithOptionalResult(
        const std::string& requestId,
        const std::string& trustedRequesterPrincipal,
        const std::string& auditUserId);

    smithos::core::Result<std::vector<smithos::ipc::DBusValue>> executeStoredWithResult(
        const std::string& requestId,
        const std::string& trustedRequesterPrincipal,
        const std::string& auditUserId);

private:
    struct PendingExecution {
        ApprovalRequest request;
        std::vector<smithos::ipc::DBusValue> arguments;
        std::optional<smithos::ipc::DBusCallContext> requesterContext;
        std::chrono::system_clock::time_point expiresAt;
    };

    void purgeExpiredLocked(std::chrono::system_clock::time_point now);

    smithos::core::Result<std::string> requestInternal(
        const std::string& trustedRequesterPrincipal,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& arguments,
        std::chrono::seconds lifetime,
        std::optional<smithos::ipc::DBusCallContext> requesterContext);

    ApprovalManager& manager_;
    ApprovalExecutionGate& gate_;
    std::mutex mutex_;
    std::unordered_map<std::string, Executor> executors_;
    std::unordered_map<std::string, ContextExecutor> contextExecutors_;
    std::unordered_map<std::string, ContextResultExecutor> contextResultExecutors_;
    ExecutionFailureObserver executionFailureObserver_;
    std::unordered_map<std::string, PendingExecution> requests_;
};

} // namespace smithos::security
