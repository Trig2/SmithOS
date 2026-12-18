#include "smithos/security/approval_broker.hpp"

#include <utility>

namespace smithos::security {
namespace {
smithos::core::SmithError brokerError(const std::string& message) {
    return smithos::core::SmithError(
        smithos::core::ErrorCategory::Permission, 0, message);
}
}

ApprovalBroker::ApprovalBroker(ApprovalManager& manager,
                               ApprovalAuthenticator& authenticator,
                               AuditLogger& auditLogger)
    : manager_(manager), authenticator_(authenticator), auditLogger_(auditLogger) {}

smithos::core::Result<void> ApprovalBroker::decide(
    const smithos::ipc::DBusCallContext& caller,
    const std::string& requestId,
    bool approved) {
    // These fields are populated from the bus daemon's credential query.
    // Do not accept a UID/PID or approver principal from the method payload.
    if (caller.sender.empty() || !caller.hasUnixUser) {
        return smithos::core::Result<void>(brokerError("approval caller has no daemon-verified D-Bus identity"));
    }

    auto pending = manager_.getPending(requestId);
    if (!pending.ok()) return smithos::core::Result<void>(pending.error());

    auto authenticated = authenticator_.authenticate(caller, pending.value(), approved);
    if (!authenticated.ok()) {
        const auto audit = auditLogger_.logAuthorizationRequest(
            "", std::to_string(caller.userId), pending.value().operation,
            approved ? "human approval authentication failed"
                     : "human denial authentication failed",
            "approval_request_id=" + requestId + "; " + authenticated.error().message(), false);
        if (!audit.ok()) {
            return smithos::core::Result<void>(brokerError("audit log write failed; approval decision refused"));
        }
        return smithos::core::Result<void>(authenticated.error());
    }

    const std::string approverPrincipal = authenticated.value();
    if (approverPrincipal.empty()) {
        return smithos::core::Result<void>(brokerError("authenticator returned an empty verified principal"));
    }

    // The audit write runs inside ApprovalManager's decision lock and before
    // state mutation. If auditing fails, the request remains Pending.
    return manager_.decideAuthenticated(
        requestId, approverPrincipal, approved,
        [this, &caller, &pending, &requestId, approved, &approverPrincipal]() {
            return auditLogger_.logAuthorizationRequest(
                "", std::to_string(caller.userId), pending.value().operation,
                approved ? "authenticated human approval"
                         : "authenticated human denial",
                "approval_request_id=" + requestId +
                    "; approver=" + approverPrincipal +
                    "; authenticated by configured approval authority", approved);
        });
}

} // namespace smithos::security
