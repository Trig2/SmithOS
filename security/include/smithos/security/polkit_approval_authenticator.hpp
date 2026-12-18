#pragma once

#include <string>

#include "smithos/security/approval_broker.hpp"
#include "smithos/security/polkit_authority.hpp"

namespace smithos::security {

// Authenticates the D-Bus caller through the active PolicyKit session agent.
// The caller UID must come from D-Bus daemon credentials; no identity or
// operation data is accepted from frontend method arguments.
class PolkitApprovalAuthenticator final : public ApprovalAuthenticator {
public:
    explicit PolkitApprovalAuthenticator(
        PolkitAuthority& authority,
        std::string actionId = "org.smithos.approval.decide");

    smithos::core::Result<std::string> authenticate(
        const smithos::ipc::DBusCallContext& caller,
        const ApprovalSummary& request,
        bool approved) override;

private:
    PolkitAuthority& authority_;
    std::string actionId_;
};

} // namespace smithos::security
