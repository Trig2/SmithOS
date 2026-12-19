#include "smithos/runtime/application_execution_approval_observer.hpp"

#include <utility>

namespace {
smithos::core::Result<void> ignoreUnrelatedApproval(
    const smithos::core::SmithError& error) {
    if (error.category() == smithos::core::ErrorCategory::NotFound) return {};
    return error;
}
} // namespace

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

    auto existing = coordinator_.findByApprovalRequestId(requestId);
    if (!existing.ok()) return ignoreUnrelatedApproval(existing.error());

    auto failed = coordinator_.markFailedByApprovalRequestId(requestId);
    if (!failed.ok()) return ignoreUnrelatedApproval(failed.error());
    return {};
}

smithos::core::Result<void> ApplicationExecutionApprovalObserver::onExpired(
    const std::string& requestId) {
    auto existing = coordinator_.findByApprovalRequestId(requestId);
    if (!existing.ok()) return ignoreUnrelatedApproval(existing.error());

    auto failed = coordinator_.markFailedByApprovalRequestId(requestId);
    if (!failed.ok()) return ignoreUnrelatedApproval(failed.error());
    return {};
}

} // namespace smithos::runtime
