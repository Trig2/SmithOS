#include "smithos/security/approval_execution_gate.hpp"

namespace smithos::security {
namespace {
smithos::core::SmithError gateError(smithos::core::ErrorCategory category,
                                    const std::string& message) {
    return smithos::core::SmithError(category, 0, message);
}
}

ApprovalExecutionGate::ApprovalExecutionGate(ApprovalManager& manager,
                                             AuditLogger& auditLogger)
    : manager_(manager), auditLogger_(auditLogger) {}

smithos::core::Result<void> ApprovalExecutionGate::execute(
    const std::string& requestId,
    const ApprovalRequest& exactRequest,
    const std::string& auditUserId,
    const std::function<smithos::core::Result<void>()>& executor) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;

    if (requestId.empty() || exactRequest.requesterPrincipal.empty() ||
        exactRequest.operation.empty() || !executor) {
        return Result<void>(gateError(ErrorCategory::InvalidArgument,
            "approval execution requires a request ID, trusted requester, operation, and executor"));
    }

    // This durable preflight record must exist before the one-time approval is
    // consumed. A failed audit write leaves the approval available for retry.
    auto attemptAudit = auditLogger_.logAuthorizationRequest(
        "", auditUserId, exactRequest.operation, "approved execution attempt",
        "approval_request_id=" + requestId + "; execution authorization preflight",
        true);
    if (!attemptAudit.ok()) {
        return Result<void>(gateError(ErrorCategory::Database,
            "audit log write failed; approved operation was not executed"));
    }

    auto consumed = manager_.consume(requestId, exactRequest);
    if (!consumed.ok()) return consumed;

    auto execution = executor();
    if (!execution.ok()) {
        auto outcomeAudit = auditLogger_.logToolExecution(
            auditUserId, exactRequest.operation, exactRequest.operation,
            "approval_request_id=" + requestId + "; executor returned failure",
            false, execution.error().message());
        if (!outcomeAudit.ok()) {
            return Result<void>(gateError(ErrorCategory::Database,
                "operation failed and its outcome could not be audited: " +
                outcomeAudit.error().message()));
        }
        return execution;
    }

    auto outcomeAudit = auditLogger_.logToolExecution(
        auditUserId, exactRequest.operation, exactRequest.operation,
        "approval_request_id=" + requestId + "; executor completed",
        true);
    if (!outcomeAudit.ok()) {
        // The operation has already run. Report the audit failure explicitly;
        // never claim that the operation was rolled back.
        return Result<void>(gateError(ErrorCategory::Database,
            "operation executed, but its successful outcome could not be audited"));
    }
    return {};
}

} // namespace smithos::security
