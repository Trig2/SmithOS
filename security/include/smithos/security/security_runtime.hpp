#pragma once

#include <chrono>
#include <functional>
#include <string>
#include <vector>

#include "smithos/core/service.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/approval_execution_gate.hpp"
#include "smithos/security/approval_dispatcher.hpp"
#include "smithos/security/approval_manager.hpp"
#include "smithos/security/approval_request_factory.hpp"
#include "smithos/security/approval_service.hpp"
#include "smithos/security/audit_logger.hpp"
#include "smithos/security/polkit_authority.hpp"

namespace smithos::security {

// Owns the process-wide approval dependencies. Register one instance with
// Backend before initialization, then inject this runtime into trusted backend
// components. Never expose requestApproval() as an untrusted D-Bus method:
// trustedRequesterPrincipal must be assigned by the caller's internal service.
class SecurityRuntime final : public smithos::core::Service {
public:
    SecurityRuntime();
    ~SecurityRuntime() override;

    SecurityRuntime(const SecurityRuntime&) = delete;
    SecurityRuntime& operator=(const SecurityRuntime&) = delete;

    smithos::core::Result<void> initialize() override;
    smithos::core::Result<void> start() override;
    smithos::core::Result<void> stop() override;
    smithos::core::Result<void> shutdown() override;
    bool isHealthy() const override;
    int startupOrder() const override { return -100; }

    smithos::core::Result<std::string> requestApproval(
        const smithos::ipc::DBusCallContext& verifiedRequester,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& arguments,
        std::chrono::seconds lifetime = std::chrono::seconds{60});

    smithos::core::Result<std::string> requestApproval(
        const std::string& trustedRequesterPrincipal,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& arguments,
        std::chrono::seconds lifetime = std::chrono::seconds{60});

    // Register only backend-owned executors. Never expose this registration API
    // to D-Bus clients or AI tool arguments.
    smithos::core::Result<void> registerApprovedOperation(
        const std::string& operation, ApprovalDispatcher::Executor executor);
    smithos::core::Result<void> registerContextApprovedOperation(
        const std::string& operation, ApprovalDispatcher::ContextExecutor executor);
    smithos::core::Result<void> registerContextResultApprovedOperation(
        const std::string& operation, ApprovalDispatcher::ContextResultExecutor executor);

    smithos::core::Result<void> executeRegisteredApproval(
        const std::string& requestId,
        const std::string& trustedRequesterPrincipal,
        const std::string& operation,
        const std::vector<smithos::ipc::DBusValue>& exactArguments,
        const std::string& auditUserId);
    smithos::core::Result<std::vector<smithos::ipc::DBusValue>> executeStoredApprovalWithResult(
        const std::string& requestId,
        const std::string& trustedRequesterPrincipal,
        const std::string& auditUserId);

    // Legacy internal executor hook retained for existing trusted tests/callers.
    smithos::core::Result<void> executeApproved(
        const std::string& requestId,
        const ApprovalRequest& exactRequest,
        const std::string& auditUserId,
        const std::function<smithos::core::Result<void>()>& executor);

    // Configure runtime reconciliation before initialize/start. The callback
    // is invoked for each approval request that expires.
    using ApprovedExecutionResultObserver = std::function<smithos::core::Result<void>(
        const std::string&, const std::vector<smithos::ipc::DBusValue>&)>;

    // Internal backend observer for trusted typed results. Results are never
    // returned through the ApprovalService D-Bus method.
    smithos::core::Result<void> setApprovedExecutionResultObserver(
        ApprovedExecutionResultObserver observer);
    smithos::core::Result<void> setApprovedExecutionFailureObserver(
        ApprovalDispatcher::ExecutionFailureObserver observer);

    smithos::core::Result<void> setApprovalDecisionObserver(
        ApprovalService::DecisionObserver observer);
    smithos::core::Result<void> setApprovalExpirationObserver(
        ApprovalService::ExpirationObserver observer);

    ApprovalManager& approvalManager() { return approvalManager_; }
    AuditLogger& auditLogger() { return auditLogger_; }

private:
    smithos::core::Result<void> executeApprovalForCaller(
        const smithos::ipc::DBusCallContext& caller,
        const std::string& requestId);

    ApprovalManager approvalManager_;
    AuditLogger auditLogger_;
    PolkitAuthority polkitAuthority_;
    ApprovalService approvalService_;
    ApprovalExecutionGate executionGate_;
    ApprovalDispatcher approvalDispatcher_;
    ApprovalService::DecisionObserver decisionObserver_;
    ApprovedExecutionResultObserver approvedExecutionResultObserver_;
    ApprovalService::ExpirationObserver expirationObserver_;
    bool auditInitialized_ = false;
};

} // namespace smithos::security
