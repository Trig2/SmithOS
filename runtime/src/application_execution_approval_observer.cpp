#include "smithos/runtime/application_execution_approval_observer.hpp"

#include <mutex>
#include <utility>

namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::runtime::ApplicationExecutionCoordinator;

Result<void> ignoreUnrelatedApproval(const SmithError& error) {
    if (error.category() == ErrorCategory::NotFound) return {};
    return error;
}

Result<void> observerUnavailable() {
    return SmithError(ErrorCategory::Service, 0,
        "application execution approval observer is no longer available");
}

Result<void> reconcilePendingFailure(
    ApplicationExecutionCoordinator& coordinator,
    const std::string& requestId) {
    auto existing = coordinator.findByApprovalRequestId(requestId);
    if (!existing.ok()) return ignoreUnrelatedApproval(existing.error());

    // Approval lifecycle events are only allowed to close a launch that is
    // still awaiting approval. Duplicate failure notifications are idempotent;
    // a delayed event must never overwrite a launch that has advanced.
    if (existing.value().state !=
        smithos::runtime::ApplicationExecutionState::LaunchPending) {
        return {};
    }

    auto failed = coordinator.markFailedByApprovalRequestId(requestId);
    if (failed.ok()) return {};

    // Reconcile a race with execution/eviction after the initial lookup.
    if (failed.error().category() == ErrorCategory::NotFound) return {};
    if (failed.error().category() == ErrorCategory::InvalidArgument) {
        auto latest = coordinator.findByApprovalRequestId(requestId);
        if (!latest.ok() && latest.error().category() == ErrorCategory::NotFound) {
            return {};
        }
        if (latest.ok() && latest.value().state !=
            smithos::runtime::ApplicationExecutionState::LaunchPending) {
            return {};
        }
    }
    return failed.error();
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
