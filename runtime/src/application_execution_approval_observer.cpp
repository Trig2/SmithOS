#include "smithos/runtime/application_execution_approval_observer.hpp"

#include <utility>

namespace smithos::runtime {

ApplicationExecutionApprovalObserver::ApplicationExecutionApprovalObserver(
    ApplicationExecutionCoordinator& coordinator)
    : coordinator_(coordinator) {}

smithos::security::ApprovalService::DecisionObserver
ApplicationExecutionApprovalObserver::decisionObserver() {
    return [this](const std::string& requestId, bool approved) {
        return onDecision(requestId, approved);
    };
}

smithos::security::ApprovalService::ExpirationObserver
ApplicationExecutionApprovalObserver::expirationObserver() {
    return [this](const std::string& requestId) {
        return onExpired(requestId);
    };
}

smithos::core::Result<void> ApplicationExecutionApprovalObserver::onDecision(
    const std::string& requestId, bool approved) {
    if (approved) return {};

    auto failed = coordinator_.markFailedByApprovalRequestId(requestId);
    if (!failed.ok()) return failed.error();
    return {};
}

smithos::core::Result<void> ApplicationExecutionApprovalObserver::onExpired(
    const std::string& requestId) {
    auto failed = coordinator_.markFailedByApprovalRequestId(requestId);
    if (!failed.ok()) return failed.error();
    return {};
}

} // namespace smithos::runtime
