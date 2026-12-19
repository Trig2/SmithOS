#pragma once

#include <string>

#include "smithos/core/error.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/approval_manager.hpp"
#include "smithos/security/audit_logger.hpp"

namespace smithos::security {

// Implementations must authenticate an interactive human decision using the
// daemon-derived D-Bus context and the immutable operation summary. Never
// derive the approver identity from method arguments or frontend-provided text.
class ApprovalAuthenticator {
public:
    virtual ~ApprovalAuthenticator() = default;
    virtual smithos::core::Result<std::string> authenticate(
        const smithos::ipc::DBusCallContext& caller,
        const ApprovalSummary& request,
        bool approved) = 0;
};

// Internal broker seam. It is deliberately not exposed as a D-Bus service yet:
// production construction requires a trusted authenticator implementation.
class ApprovalBroker {
public:
    ApprovalBroker(ApprovalManager& manager,
                   ApprovalAuthenticator& authenticator,
                   AuditLogger& auditLogger);

    ApprovalBroker(const ApprovalBroker&) = delete;
    ApprovalBroker& operator=(const ApprovalBroker&) = delete;

    smithos::core::Result<void> decide(
        const smithos::ipc::DBusCallContext& caller,
        const std::string& requestId,
        bool approved);

private:
    ApprovalManager& manager_;
    ApprovalAuthenticator& authenticator_;
    AuditLogger& auditLogger_;
};

} // namespace smithos::security
