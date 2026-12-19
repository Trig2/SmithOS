#pragma once

#include <memory>

#include "smithos/runtime/application_execution_coordinator.hpp"
#include "smithos/security/approval_service.hpp"

namespace smithos::runtime {

// Bridges committed approval lifecycle events to pending application launches.
// Approval itself never starts a process; only denial and expiry close a
// still-pending execution. The coordinator enforces the exact approval-ID match.
class ApplicationExecutionApprovalObserver final {
public:
    explicit ApplicationExecutionApprovalObserver(
        ApplicationExecutionCoordinator& coordinator);
    ~ApplicationExecutionApprovalObserver();

    smithos::security::ApprovalService::DecisionObserver decisionObserver();
    smithos::security::ApprovalService::ExpirationObserver expirationObserver();

private:
    struct SharedState;
    std::shared_ptr<SharedState> state_;
};

} // namespace smithos::runtime
