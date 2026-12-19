#pragma once

#include <functional>
#include <string>

#include "smithos/core/error.hpp"
#include "smithos/security/approval_manager.hpp"
#include "smithos/security/audit_logger.hpp"

namespace smithos::security {

// Internal execution boundary for trusted manager/backend code. Do not expose
// this class directly over D-Bus: the requester principal must be assigned by
// the trusted AI/backend service, never accepted from an untrusted client.
class ApprovalExecutionGate {
public:
    ApprovalExecutionGate(ApprovalManager& manager, AuditLogger& auditLogger);

    ApprovalExecutionGate(const ApprovalExecutionGate&) = delete;
    ApprovalExecutionGate& operator=(const ApprovalExecutionGate&) = delete;

    // Records an execution attempt before consuming the approval. The exact
    // request (including canonical arguments and requester identity) must be
    // reconstructed by the trusted caller from the operation being dispatched.
    // An approval is consumed before executor() is invoked and can never be
    // replayed, even if the executor fails.
    smithos::core::Result<void> execute(
        const std::string& requestId,
        const ApprovalRequest& exactRequest,
        const std::string& auditUserId,
        const std::function<smithos::core::Result<void>()>& executor);

private:
    ApprovalManager& manager_;
    AuditLogger& auditLogger_;
};

} // namespace smithos::security
