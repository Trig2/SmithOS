#include <gtest/gtest.h>

#include <functional>
#include <thread>
#include <unistd.h>

#include "smithos/runtime/application_execution_approval_observer.hpp"

using namespace smithos::runtime;

namespace {
class FakeApprovedLauncher final : public IApprovedApplicationLauncher {
public:
    smithos::core::Result<ApprovedLaunchSubmission> requestLaunch(
        const ApplicationLaunchRequest&,
        const smithos::ipc::DBusCallContext&) override {
        if (onRequest) onRequest(approvalId);
        return ApprovedLaunchSubmission{approvalId};
    }
    std::function<void(const std::string&)> onRequest;
    std::string approvalId = "observer-approval";
};

smithos::ipc::DBusCallContext verifiedCaller() {
    smithos::ipc::DBusCallContext context;
    context.sender = ":1.77";
    context.userId = static_cast<std::uint32_t>(getuid());
    context.processId = static_cast<std::uint32_t>(getpid());
    context.hasUnixUser = true;
    context.hasUnixProcess = true;
    auto start = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    EXPECT_TRUE(start.ok());
    if (start.ok()) context.processStartTimeTicks = start.value();
    return context;
}

struct Fixture {
    Fixture() {
        auto app = ApplicationId::parse("org.example.Editor");
        auto correlation = LaunchCorrelationId::parse("observer-test");
        EXPECT_TRUE(app.ok());
        EXPECT_TRUE(correlation.ok());
        applicationId = app.value();
        request = {app.value(), correlation.value()};
        ApplicationMetadata metadata{app.value(), "Editor",
            "/usr/share/applications/editor.desktop", true, 0};
        EXPECT_TRUE(registry.replaceSnapshot({metadata}).ok());
    }

    ApplicationRegistry registry;
    FakeApprovedLauncher launcher;
    ApplicationId applicationId;
    ApplicationLaunchRequest request;
};
} // namespace

TEST(ApplicationExecutionApprovalObserverTest, DenialFailsMatchingPendingExecution) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto notified = observer.decisionObserver()("observer-approval", false);
    ASSERT_TRUE(notified.ok()) << notified.error().message();
    auto state = coordinator.find(created.value().executionId);
    ASSERT_TRUE(state.ok());
    EXPECT_EQ(state.value().state, ApplicationExecutionState::Failed);
}

TEST(ApplicationExecutionApprovalObserverTest, ApprovalDoesNotLaunchOrChangePendingState) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto notified = observer.decisionObserver()("observer-approval", true);
    ASSERT_TRUE(notified.ok());
    auto state = coordinator.find(created.value().executionId);
    ASSERT_TRUE(state.ok());
    EXPECT_EQ(state.value().state, ApplicationExecutionState::LaunchPending);
}

TEST(ApplicationExecutionApprovalObserverTest, UnrelatedApprovalEventsAreIgnored) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);

    EXPECT_TRUE(observer.decisionObserver()("other-subsystem-request", false).ok());
    EXPECT_TRUE(observer.expirationObserver()("other-subsystem-request").ok());
    EXPECT_TRUE(coordinator.snapshot().empty());
}

TEST(ApplicationExecutionApprovalObserverTest, ExpiryFailsMatchingPendingExecution) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto notified = observer.expirationObserver()("observer-approval");
    ASSERT_TRUE(notified.ok()) << notified.error().message();
    auto state = coordinator.find(created.value().executionId);
    ASSERT_TRUE(state.ok());
    EXPECT_EQ(state.value().state, ApplicationExecutionState::Failed);
}

TEST(ApplicationExecutionApprovalObserverTest, CallbacksDoNotRetainDestroyedObserver) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    smithos::security::ApprovalService::DecisionObserver decision;
    smithos::security::ApprovalService::ExpirationObserver expiry;
    {
        ApplicationExecutionApprovalObserver observer(coordinator);
        decision = observer.decisionObserver();
        expiry = observer.expirationObserver();
    }

    auto decisionResult = decision("observer-approval", false);
    ASSERT_FALSE(decisionResult.ok());
    EXPECT_EQ(decisionResult.error().category(),
              smithos::core::ErrorCategory::Service);

    auto expiryResult = expiry("observer-approval");
    ASSERT_FALSE(expiryResult.ok());
    EXPECT_EQ(expiryResult.error().category(),
              smithos::core::ErrorCategory::Service);
}

TEST(ApplicationExecutionApprovalObserverTest, DuplicateDenialIsIdempotent) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto first = observer.decisionObserver()("observer-approval", false);
    ASSERT_TRUE(first.ok());
    auto duplicate = observer.decisionObserver()("observer-approval", false);
    EXPECT_TRUE(duplicate.ok());
}

TEST(ApplicationExecutionApprovalObserverTest, DelayedDenialDoesNotRegressRunningExecution) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());

    const ProcessIncarnation process{
        getpid(), smithos::ipc::getProcessStartTimeTicks(getpid(), getuid()).value()};
    ASSERT_TRUE(coordinator.markStarting(created.value().executionId, 77).ok());
    ASSERT_TRUE(coordinator.markRunning(created.value().executionId, process).ok());

    auto delayed = observer.decisionObserver()("observer-approval", false);
    ASSERT_TRUE(delayed.ok());
    auto state = coordinator.find(created.value().executionId);
    ASSERT_TRUE(state.ok());
    EXPECT_EQ(state.value().state, ApplicationExecutionState::Running);
}

TEST(ApplicationExecutionApprovalObserverTest, DuplicateExpiryIsIdempotent) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto first = observer.expirationObserver()("observer-approval");
    ASSERT_TRUE(first.ok());
    auto duplicate = observer.expirationObserver()("observer-approval");
    EXPECT_TRUE(duplicate.ok());
}

TEST(ApplicationExecutionApprovalObserverTest, DelayedExpiryDoesNotRegressRunningExecution) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto start = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    ASSERT_TRUE(start.ok());
    const ProcessIncarnation process{getpid(), start.value()};
    ASSERT_TRUE(coordinator.markStarting(created.value().executionId, 77).ok());
    ASSERT_TRUE(coordinator.markRunning(created.value().executionId, process).ok());

    auto delayed = observer.expirationObserver()("observer-approval");
    ASSERT_TRUE(delayed.ok());
    auto state = coordinator.find(created.value().executionId);
    ASSERT_TRUE(state.ok());
    EXPECT_EQ(state.value().state, ApplicationExecutionState::Running);
}


TEST(ApplicationExecutionApprovalObserverTest, EarlyDenialIsReconciledWhenApprovalIdIsBound) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    fixture.launcher.onRequest = [&](const std::string& id) {
        EXPECT_TRUE(observer.decisionObserver()(id, false).ok());
    };

    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());
    EXPECT_EQ(created.value().state, ApplicationExecutionState::Failed);
    auto byApproval = coordinator.findByApprovalRequestId(fixture.launcher.approvalId);
    ASSERT_TRUE(byApproval.ok());
    EXPECT_EQ(byApproval.value().state, ApplicationExecutionState::Failed);
}

TEST(ApplicationExecutionApprovalObserverTest, EarlyExpiryIsReconciledWhenApprovalIdIsBound) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    fixture.launcher.onRequest = [&](const std::string& id) {
        EXPECT_TRUE(observer.expirationObserver()(id).ok());
    };

    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());
    EXPECT_EQ(created.value().state, ApplicationExecutionState::Failed);
}

TEST(ApplicationExecutionApprovalObserverTest, EarlyFailureTombstonesAreBoundedAndDeduplicated) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    for (int i = 0; i < 10000; ++i) {
        EXPECT_TRUE(coordinator.reconcileApprovalFailureByRequestId(
            "unmatched-approval-" + std::to_string(i)).ok());
    }
    // Never evict an earlier lifecycle event silently: once bounded capacity
    // is exhausted, surface a reconciliation failure instead.
    auto overflow = coordinator.reconcileApprovalFailureByRequestId(
        "unmatched-approval-overflow");
    ASSERT_FALSE(overflow.ok());
    EXPECT_EQ(overflow.error().category(), smithos::core::ErrorCategory::Service);
    EXPECT_TRUE(coordinator.reconcileApprovalFailureByRequestId(
        "unmatched-approval-9999").ok());
}


TEST(ApplicationExecutionApprovalObserverTest, ConcurrentDenialRacingApprovalIdBindingFailsExecution) {
    Fixture fixture;
    ApplicationExecutionCoordinator coordinator(fixture.registry, fixture.launcher);
    ApplicationExecutionApprovalObserver observer(coordinator);
    std::thread notification;
    fixture.launcher.onRequest = [&](const std::string& id) {
        notification = std::thread([&, id] {
            EXPECT_TRUE(observer.decisionObserver()(id, false).ok());
        });
    };

    auto created = coordinator.requestLaunch(fixture.request, verifiedCaller());
    ASSERT_TRUE(created.ok());
    ASSERT_TRUE(notification.joinable());
    notification.join();
    auto state = coordinator.find(created.value().executionId);
    ASSERT_TRUE(state.ok());
    EXPECT_EQ(state.value().state, ApplicationExecutionState::Failed);
}
