#include "smithos/security/polkit_approval_authenticator.hpp"

#include <limits>
#include <string>
#include <sys/types.h>
#include <utility>

namespace smithos::security {
namespace {
smithos::core::SmithError authenticatorError(const std::string& message) {
    return smithos::core::SmithError(
        smithos::core::ErrorCategory::Permission, 0, message);
}
}

PolkitApprovalAuthenticator::PolkitApprovalAuthenticator(
    PolkitAuthority& authority, std::string actionId)
    : authority_(authority), actionId_(std::move(actionId)) {}

smithos::core::Result<std::string> PolkitApprovalAuthenticator::authenticate(
    const smithos::ipc::DBusCallContext& caller,
    const ApprovalSummary& request,
    bool approved) {
    if (caller.sender.empty() || !caller.hasUnixUser) {
        return authenticatorError(
            "PolicyKit approval requires daemon-verified D-Bus caller credentials");
    }
    if (actionId_.empty() || request.requestId.empty() || request.operation.empty()) {
        return authenticatorError("PolicyKit approval context is incomplete");
    }
    if (caller.userId > static_cast<uint32_t>(std::numeric_limits<uid_t>::max())) {
        return authenticatorError("D-Bus caller UID is outside the supported range");
    }

    // Pass only the daemon-resolved UID as the PolicyKit subject. Operation
    // arguments are deliberately excluded from the authentication prompt.
    const std::string uid = std::to_string(caller.userId);
    const std::string message =
        approved ? "Authenticate to approve a SmithOS system operation"
                 : "Authenticate to deny a SmithOS system operation";
    const std::string details =
        "Operation: " + request.operation + "\nApproval request: " + request.requestId;

    auto authorization = authority_.obtainAuthorization(
        actionId_, "unix-user", uid, message, details);
    if (!authorization.ok()) {
        return authorization.error();
    }

    // The temporary authorization token, if any, is intentionally not exposed
    // to callers or persisted. The authenticated principal is derived solely
    // from the daemon-provided UID.
    return "unix-user:" + uid;
}

} // namespace smithos::security
