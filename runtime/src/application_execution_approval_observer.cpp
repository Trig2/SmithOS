#include "smithos/runtime/application_execution_approval_observer.hpp"

#include <mutex>
#include <utility>

namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::runtime::ApplicationExecutionCoordinator;

Result<void> observerUnavailable() {
    return SmithError(ErrorCategory::Service, 0,
        "application execution approval observer is no longer available");
}

Result<void> reconcilePendingFailure(
    ApplicationExecutionCoordinator& coordinator,
    const std::string& requestId) {
    // The coordinator records a bounded tombstone if the launcher has not
    // yet returned this approval ID. This closes decision-before-correlation
    // races without allowing delayed events to regress advanced executions.
    return coordinator.reconcileApprovalFailureByRequestId(requestId);
}

Result<void> reconcileDecision(
    ApplicationExecutionCoordinator& coordinator,
    const std::string& requestId, bool approved) {
    if (approved) return {};
    return reconcilePendingFailure(coordinator, requestId);
}

Result<void> reconcileExpiry(
    ApplicationExecutionCoordinator& coordinator,
    const std::string& requestId) {
    return reconcilePendingFailure(coordinator, requestId);
}
} // namespace

namespace smithos::runtime {

struct ApplicationExecutionApprovalObserver::SharedState {
    explicit SharedState(ApplicationExecutionCoordinator& value)
        : coordinator(&value) {}
    std::mutex mutex;
    ApplicationExecutionCoordinator* coordinator;
};

ApplicationExecutionApprovalObserver::ApplicationExecutionApprovalObserver(
    ApplicationExecutionCoordinator& coordinator)
    : state_(std::make_shared<SharedState>(coordinator)) {}

ApplicationExecutionApprovalObserver::~ApplicationExecutionApprovalObserver() {
    if (!state_) return;
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->coordinator = nullptr;
}

smithos::security::ApprovalService::DecisionObserver
ApplicationExecutionApprovalObserver::decisionObserver() {
    std::weak_ptr<SharedState> weakState = state_;
    return [weakState](const std::string& requestId, bool approved) {
        auto state = weakState.lock();
        if (!state) return observerUnavailable();
        std::lock_guard<std::mutex> lock(state->mutex);
        if (!state->coordinator) return observerUnavailable();
        return reconcileDecision(*state->coordinator, requestId, approved);
    };
}

smithos::security::ApprovalService::ExpirationObserver
ApplicationExecutionApprovalObserver::expirationObserver() {
    std::weak_ptr<SharedState> weakState = state_;
    return [weakState](const std::string& requestId) {
        auto state = weakState.lock();
        if (!state) return observerUnavailable();
        std::lock_guard<std::mutex> lock(state->mutex);
        if (!state->coordinator) return observerUnavailable();
        return reconcileExpiry(*state->coordinator, requestId);
    };
}

} // namespace smithos::runtime
