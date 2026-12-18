#pragma once

#include <atomic>
#include <string>
#include <thread>

#include "smithos/core/service.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/approval_broker.hpp"
#include "smithos/security/approval_manager.hpp"
#include "smithos/security/audit_logger.hpp"
#include "smithos/security/polkit_approval_authenticator.hpp"

namespace smithos::security {

// System-bus endpoint for the trusted approval UI. Listing requires a separate
// PolicyKit action; decisions always pass through ApprovalBroker.
class ApprovalService final : public smithos::core::Service {
public:
    ApprovalService(ApprovalManager& manager, AuditLogger& auditLogger,
                    PolkitAuthority& authority);
    ~ApprovalService() override;

    ApprovalService(const ApprovalService&) = delete;
    ApprovalService& operator=(const ApprovalService&) = delete;

    smithos::core::Result<void> initialize() override;
    smithos::core::Result<void> start() override;
    smithos::core::Result<void> stop() override;
    smithos::core::Result<void> shutdown() override;
    bool isHealthy() const override;

private:
    smithos::core::Result<std::vector<smithos::ipc::DBusValue>> listPending(
        const smithos::ipc::DBusCallContext& caller,
        const std::vector<smithos::ipc::DBusValue>& arguments);
    smithos::core::Result<std::vector<smithos::ipc::DBusValue>> decide(
        const smithos::ipc::DBusCallContext& caller,
        const std::vector<smithos::ipc::DBusValue>& arguments,
        bool approved);
    void eventLoop();

    ApprovalManager& manager_;
    AuditLogger& auditLogger_;
    PolkitAuthority& authority_;
    PolkitApprovalAuthenticator authenticator_;
    ApprovalBroker broker_;
    smithos::ipc::DbusConnection dbus_;
    std::atomic<bool> running_{false};
    std::thread eventThread_;
};

} // namespace smithos::security
