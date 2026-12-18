#include "smithos/security/approval_request_factory.hpp"

#include "smithos/core/error.hpp"

namespace smithos::security {

smithos::core::Result<ApprovalRequest> ApprovalRequestFactory::fromTypedCall(
    const std::string& trustedRequesterPrincipal,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime) {
    using smithos::core::ErrorCategory;
    using smithos::core::SmithError;

    if (trustedRequesterPrincipal.empty() || operation.empty()) {
        return SmithError(ErrorCategory::InvalidArgument, 0,
            "approval request requires a trusted requester principal and operation");
    }
    if (lifetime <= std::chrono::seconds::zero() ||
        lifetime > std::chrono::minutes(5)) {
        return SmithError(ErrorCategory::InvalidArgument, 0,
            "approval request lifetime must be between 1 second and 5 minutes");
    }

    ApprovalRequest request;
    request.requesterPrincipal = trustedRequesterPrincipal;
    request.operation = operation;
    request.arguments = smithos::ipc::canonicalizeArguments(arguments);
    request.lifetime = lifetime;
    return request;
}

} // namespace smithos::security
