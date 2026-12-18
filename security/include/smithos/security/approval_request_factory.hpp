#pragma once

#include <chrono>
#include <string>
#include <vector>

#include "smithos/ipc/dbus.hpp"
#include "smithos/security/approval_manager.hpp"

namespace smithos::security {

// Converts a decoded, signature-validated D-Bus call into the immutable
// argument binding stored by ApprovalManager. This is an internal backend API:
// requesterPrincipal must come from trusted SmithOS code, never from a
// D-Bus argument or AI-generated text.
class ApprovalRequestFactory {
public:
    static smithos::core::Result<ApprovalRequest> fromTypedCall(
        const std::string& trustedRequesterPrincipal,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& arguments,
        std::chrono::seconds lifetime = std::chrono::seconds{60});
};

} // namespace smithos::security
