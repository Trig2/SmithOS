#include <gtest/gtest.h>
#include <unistd.h>

#include "smithos/runtime/application_execution_coordinator.hpp"

using namespace smithos::runtime;

namespace {
class FakeApprovedLauncher final : public IApprovedApplicationLauncher {
public:
    smithos::core::Result<ApprovedLaunchSubmission> requestLaunch(
        const ApplicationLaunchRequest&,
        const smithos::ipc::DBusCallContext&) override {
        ++calls;
        if (fail) return smithos::core::SmithError(
            smithos::core::ErrorCategory::Permission, 0, "approval request denied");
        if (reuseApprovalId) return ApprovedLaunchSubmission{approvalId};
        return ApprovedLaunchSubmission{
            calls == 1 ? approvalId : approvalId + "-" + std::to_string(calls)};
    }
    bool fail = false;
    bool reuseApprovalId = false;
    std::string approvalId = "approval-123";
    int calls = 0;
};

void populateRegistry(ApplicationRegistry& registry) {
    auto id = ApplicationId::parse("org.example.Editor");
    EXPECT_TRUE(id.ok());
    ApplicationMetadata metadata{id.value(), "Editor", "/usr/share/applications/editor.desktop", true, 0};
    EXPECT_TRUE(registry.replaceSnapshot({metadata}).ok());
}

smithos::ipc::DBusCallContext verifiedCaller() {
    smithos::ipc::DBusCallContext context;
    context.sender = ":1.42";
    context.userId = static_cast<std::uint32_t>(getuid());
    context.processId = static_cast<std::uint32_t>(getpid());
    context.hasUnixUser = true;
    context.hasUnixProcess = true;
    auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    EXPECT_TRUE(startTime.ok());
    if (startTime.ok()) context.processStartTimeTicks = startTime.value();
    return context;
}
}

TEST(ApplicationExecutionCoordinatorTest, RequestsApprovalAndTracksPendingExecution) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("launch-1");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto result = coordinator.requestLaunch({id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(result.ok()) << result.error().message();
    EXPECT_EQ(result.value().state, ApplicationExecutionState::LaunchPending);
    EXPECT_EQ(result.value().approvalRequestId, "approval-123");
    EXPECT_EQ(result.value().executionId, 1u);
    EXPECT_EQ(launcher.calls, 1);
    EXPECT_EQ(coordinator.snapshot().size(), 1u);
}

TEST(ApplicationExecutionCoordinatorTest, RejectsUnverifiedCallerAndNonLaunchableApps) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("launch-2");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto caller = verifiedCaller();
    caller.hasUnixProcess = false;
    EXPECT_FALSE(coordinator.requestLaunch({id.value(), correlation.value()}, caller).ok());
    EXPECT_EQ(launcher.calls, 0);

    ApplicationRegistry disabledRegistry;
    auto disabled = ApplicationMetadata{id.value(), "Editor",
        "/usr/share/applications/editor.desktop", false, 0};
    ASSERT_TRUE(disabledRegistry.replaceSnapshot({disabled}).ok());
    ApplicationExecutionCoordinator disabledCoordinator(disabledRegistry, launcher);
    EXPECT_FALSE(disabledCoordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller()).ok());
    EXPECT_EQ(launcher.calls, 0);
}

TEST(ApplicationExecutionCoordinatorTest, FailedApprovalLeavesTerminalFailure) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("launch-3");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    launcher.fail = true;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto result = coordinator.requestLaunch({id.value(), correlation.value()}, verifiedCaller());
    EXPECT_FALSE(result.ok());
    auto tracked = coordinator.find(1);
    ASSERT_TRUE(tracked.ok());
    EXPECT_EQ(tracked.value().state, ApplicationExecutionState::Failed);
    EXPECT_FALSE(coordinator.markStarting(1, 7).ok());
}

TEST(ApplicationExecutionCoordinatorTest, EnforcesBrokerAndProcessIdentityTransitions) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("launch-4");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);
    auto created = coordinator.requestLaunch({id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());

    EXPECT_FALSE(coordinator.markStarting(created.value().executionId, 0).ok());
    ASSERT_TRUE(coordinator.markStarting(created.value().executionId, 77).ok());
    EXPECT_FALSE(coordinator.markRunning(created.value().executionId, {4242, 0}).ok());
    auto running = coordinator.markRunning(created.value().executionId, {4242, 987654});
    ASSERT_TRUE(running.ok());
    EXPECT_EQ(running.value().state, ApplicationExecutionState::Running);
    EXPECT_TRUE(running.value().process.valid());

    ASSERT_TRUE(coordinator.markStopPending(created.value().executionId).ok());
    ASSERT_TRUE(coordinator.markExited(created.value().executionId).ok());
    EXPECT_FALSE(coordinator.markRunning(created.value().executionId, {4242, 987654}).ok());
}


TEST(ApplicationExecutionCoordinatorTest, ReclaimsOldestTerminalRecordAtCapacity) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("capacity-test");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);
    const auto caller = verifiedCaller();

    auto first = coordinator.requestLaunch({id.value(), correlation.value()}, caller);
    ASSERT_TRUE(first.ok());
    ASSERT_TRUE(coordinator.markFailed(first.value().executionId).ok());

    for (std::size_t index = 1;
         index < ApplicationExecutionCoordinator::kMaximumTrackedExecutions;
         ++index) {
        auto created = coordinator.requestLaunch(
            {id.value(), correlation.value()}, caller);
        ASSERT_TRUE(created.ok()) << created.error().message();
    }
    EXPECT_EQ(coordinator.snapshot().size(),
              ApplicationExecutionCoordinator::kMaximumTrackedExecutions);

    auto next = coordinator.requestLaunch({id.value(), correlation.value()}, caller);
    ASSERT_TRUE(next.ok()) << next.error().message();
    EXPECT_EQ(coordinator.snapshot().size(),
              ApplicationExecutionCoordinator::kMaximumTrackedExecutions);
    EXPECT_FALSE(coordinator.find(first.value().executionId).ok());
    EXPECT_TRUE(coordinator.find(next.value().executionId).ok());
}

TEST(ApplicationExecutionCoordinatorTest, NeverEvictsActiveExecutionsAtCapacity) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("capacity-active");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);
    const auto caller = verifiedCaller();

    for (std::size_t index = 0;
         index < ApplicationExecutionCoordinator::kMaximumTrackedExecutions;
         ++index) {
        auto created = coordinator.requestLaunch(
            {id.value(), correlation.value()}, caller);
        ASSERT_TRUE(created.ok()) << created.error().message();
    }

    auto rejected = coordinator.requestLaunch(
        {id.value(), correlation.value()}, caller);
    EXPECT_FALSE(rejected.ok());
    EXPECT_EQ(coordinator.snapshot().size(),
              ApplicationExecutionCoordinator::kMaximumTrackedExecutions);
}


TEST(ApplicationExecutionCoordinatorTest, AppliesReceiptOnlyForVerifiedLiveProcessIncarnation) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("receipt-valid");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto created = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());
    auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    ASSERT_TRUE(startTime.ok());

    const std::vector<smithos::ipc::DBusValue> receipt{
        std::uint32_t{91}, static_cast<std::int32_t>(getpid()),
        static_cast<std::uint64_t>(startTime.value())};
    auto applied = coordinator.applyLaunchReceipt(created.value().executionId, receipt);
    ASSERT_TRUE(applied.ok()) << applied.error().message();
    EXPECT_EQ(applied.value().state, ApplicationExecutionState::Running);
    EXPECT_EQ(applied.value().brokerRequestId, 91u);
    EXPECT_EQ(applied.value().process.pid, getpid());
    EXPECT_EQ(applied.value().process.startTimeTicks, startTime.value());
}

TEST(ApplicationExecutionCoordinatorTest, RejectsStaleProcessIncarnationInReceipt) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("receipt-stale");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto created = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());
    auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    ASSERT_TRUE(startTime.ok());

    const std::vector<smithos::ipc::DBusValue> staleReceipt{
        std::uint32_t{93}, static_cast<std::int32_t>(getpid()),
        static_cast<std::uint64_t>(startTime.value() + 1)};
    EXPECT_FALSE(coordinator.applyLaunchReceipt(
        created.value().executionId, staleReceipt).ok());
    auto unchanged = coordinator.find(created.value().executionId);
    ASSERT_TRUE(unchanged.ok());
    EXPECT_EQ(unchanged.value().state, ApplicationExecutionState::LaunchPending);
}

TEST(ApplicationExecutionCoordinatorTest, RejectsZeroBrokerIdWithoutChangingExecution) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("receipt-zero-broker");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto created = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());
    auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    ASSERT_TRUE(startTime.ok());

    const std::vector<smithos::ipc::DBusValue> receipt{
        std::uint32_t{0}, static_cast<std::int32_t>(getpid()),
        static_cast<std::uint64_t>(startTime.value())};
    EXPECT_FALSE(coordinator.applyLaunchReceipt(
        created.value().executionId, receipt).ok());

    auto unchanged = coordinator.find(created.value().executionId);
    ASSERT_TRUE(unchanged.ok());
    EXPECT_EQ(unchanged.value().state, ApplicationExecutionState::LaunchPending);
    EXPECT_EQ(unchanged.value().brokerRequestId, 0u);
    EXPECT_FALSE(unchanged.value().process.valid());
}

TEST(ApplicationExecutionCoordinatorTest, RejectsMalformedLaunchReceipt) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("receipt-malformed");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);
    auto created = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());

    const std::vector<smithos::ipc::DBusValue> malformed{
        std::uint32_t{94}, static_cast<std::int32_t>(getpid())};
    EXPECT_FALSE(coordinator.applyLaunchReceipt(
        created.value().executionId, malformed).ok());
}

TEST(ApplicationExecutionCoordinatorTest, FindsExecutionByApprovalRequestId) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("approval-lookup");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto created = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto found = coordinator.findByApprovalRequestId("approval-123");
    ASSERT_TRUE(found.ok()) << found.error().message();
    EXPECT_EQ(found.value().executionId, created.value().executionId);
    EXPECT_EQ(found.value().applicationId.value(), "org.example.Editor");

    EXPECT_FALSE(coordinator.findByApprovalRequestId("unknown-approval").ok());
    EXPECT_FALSE(coordinator.findByApprovalRequestId("").ok());
}

TEST(ApplicationExecutionCoordinatorTest, RejectsDuplicateApprovalRequestIdBinding) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("approval-duplicate");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    launcher.reuseApprovalId = true;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto first = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(first.ok());

    auto duplicate = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    EXPECT_FALSE(duplicate.ok());
    EXPECT_EQ(duplicate.error().category(), smithos::core::ErrorCategory::Service);

    auto bound = coordinator.findByApprovalRequestId("approval-123");
    ASSERT_TRUE(bound.ok());
    EXPECT_EQ(bound.value().executionId, first.value().executionId);

    auto executions = coordinator.snapshot();
    ASSERT_EQ(executions.size(), 2u);
    EXPECT_EQ(executions[1].state, ApplicationExecutionState::Failed);
}


TEST(ApplicationExecutionCoordinatorTest, MarksPendingExecutionFailedByApprovalId) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("approval-denied");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto created = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());

    auto failed = coordinator.markFailedByApprovalRequestId("approval-123");
    ASSERT_TRUE(failed.ok()) << failed.error().message();
    EXPECT_EQ(failed.value().executionId, created.value().executionId);
    EXPECT_EQ(failed.value().state, ApplicationExecutionState::Failed);
    EXPECT_FALSE(coordinator.markFailedByApprovalRequestId("approval-123").ok());
    EXPECT_FALSE(coordinator.markFailedByApprovalRequestId("missing").ok());
    EXPECT_FALSE(coordinator.markFailedByApprovalRequestId("").ok());
}

TEST(ApplicationExecutionCoordinatorTest, ApprovalFailureCannotFailRunningExecution) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("approval-already-running");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto created = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    ASSERT_TRUE(created.ok());
    auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    ASSERT_TRUE(startTime.ok());
    ASSERT_TRUE(coordinator.markRunning(
        created.value().executionId, std::uint32_t{105},
        ProcessIncarnation{getpid(), startTime.value()}).ok());

    auto rejected = coordinator.markFailedByApprovalRequestId("approval-123");
    EXPECT_FALSE(rejected.ok());
    auto unchanged = coordinator.find(created.value().executionId);
    ASSERT_TRUE(unchanged.ok());
    EXPECT_EQ(unchanged.value().state, ApplicationExecutionState::Running);
}


TEST(ApplicationExecutionCoordinatorTest, RejectsEmptyApprovalCorrelation) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("approval-empty");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    launcher.approvalId.clear();
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto result = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    EXPECT_FALSE(result.ok());
    auto tracked = coordinator.find(1);
    ASSERT_TRUE(tracked.ok());
    EXPECT_EQ(tracked.value().state, ApplicationExecutionState::Failed);
    EXPECT_TRUE(tracked.value().approvalRequestId.empty());
}

TEST(ApplicationExecutionCoordinatorTest, RejectsOversizedApprovalCorrelation) {
    auto id = ApplicationId::parse("org.example.Editor");
    auto correlation = LaunchCorrelationId::parse("approval-oversized");
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(correlation.ok());
    ApplicationRegistry registry;
    populateRegistry(registry);
    FakeApprovedLauncher launcher;
    launcher.approvalId.assign(
        ApplicationExecutionCoordinator::kMaximumApprovalIdBytes + 1, 'x');
    ApplicationExecutionCoordinator coordinator(registry, launcher);

    auto result = coordinator.requestLaunch(
        {id.value(), correlation.value()}, verifiedCaller());
    EXPECT_FALSE(result.ok());
    auto tracked = coordinator.find(1);
    ASSERT_TRUE(tracked.ok());
    EXPECT_EQ(tracked.value().state, ApplicationExecutionState::Failed);
    EXPECT_TRUE(tracked.value().approvalRequestId.empty());
}
