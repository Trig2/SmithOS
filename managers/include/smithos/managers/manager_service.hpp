#pragma once

#include <string>
#include <memory>
#include <functional>
#include <utility>

#include "smithos/core/service.hpp"
#include "smithos/core/error.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/permission_manager.hpp"
#include "smithos/security/audit_logger.hpp"

namespace smithos::security { class SecurityRuntime; }

namespace smithos::managers {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::core::Service;
using smithos::core::ServiceState;
using smithos::ipc::DbusConnection;

class ManagerService : public Service {
public:
    ManagerService(const std::string& id, const std::string& dbusInterface,
                   const std::string& dbusPath);
    ~ManagerService() override = default;

    ManagerService(const ManagerService&) = delete;
    ManagerService& operator=(const ManagerService&) = delete;

    static void setUseSystemBus(bool useSystemBus);
    static void setDbusNameRegistrationEnabled(bool enabled);

    Result<void> initialize() override;
    Result<void> start() override;
    Result<void> stop() override;
    Result<void> shutdown() override;

    bool isHealthy() const override;
    int startupOrder() const override { return 100; }

    const std::string& dbusInterface() const { return dbusInterface_; }
    const std::string& dbusPath() const { return dbusPath_; }
    void setSecurityRuntime(smithos::security::SecurityRuntime* runtime) { securityRuntime_ = runtime; }

protected:
    struct PolicyEvaluation {
        std::string policyName;
        smithos::security::AuthorizationResult authorization;
    };

    // Shared trusted policy evaluation for manager-owned workflows. The caller
    // must supply the daemon-resolved D-Bus context; approval creation and audit
    // remain separate responsibilities of the dispatching workflow.
    Result<PolicyEvaluation> evaluatePolicy(
        const smithos::ipc::DBusCallContext& context,
        const std::string& member,
        const std::string& requestId);

    virtual Result<void> registerSecurityOperations() { return {}; }
    smithos::security::SecurityRuntime* securityRuntime() const { return securityRuntime_; }

    // Mutation implementations are reachable only while the trusted approval
    // dispatcher is invoking their registered executor. The scope is
    // thread-local and cannot be enabled by D-Bus or ordinary manager callers.
    template <typename Action>
    auto executeApprovedMutation(const std::string& operation, Action&& action)
        -> decltype(action()) {
        struct Scope {
            std::string previous;
            explicit Scope(const std::string& current)
                : previous(ManagerService::activeApprovedOperation_) {
                ManagerService::activeApprovedOperation_ = current;
            }
            ~Scope() { ManagerService::activeApprovedOperation_ = std::move(previous); }
        } scope(operation);
        return action();
    }

    bool isApprovedMutation(const std::string& operation) const {
        return activeApprovedOperation_ == operation;
    }

    smithos::core::SmithError directMutationDenied(const std::string& operation) const {
        return smithos::core::SmithError(smithos::core::ErrorCategory::Permission, 0,
            "direct manager mutation denied; approval required for " + operation);
    }

    virtual Result<void> registerMethods() = 0;
    virtual Result<void> unregisterMethods() = 0;

    DbusConnection& dbus() { return dbus_; }
    const DbusConnection& dbus() const { return dbus_; }

private:
    std::string dbusInterface_;
    std::string dbusPath_;
    DbusConnection dbus_;
    smithos::security::PermissionManager permissionManager_;
    smithos::security::AuditLogger auditLogger_;
    bool useSystemBus_ = true;
    smithos::security::SecurityRuntime* securityRuntime_ = nullptr;
    inline static thread_local std::string activeApprovedOperation_;
};

}
