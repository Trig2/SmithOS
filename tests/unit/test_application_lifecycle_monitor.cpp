#include <gtest/gtest.h>
#include <cstdint>
#include <string>
#include <unistd.h>
#include <set>
#include <vector>

#include "smithos/runtime/application_lifecycle_monitor.hpp"

using namespace smithos::runtime;

namespace {
class FakeLauncher final : public IApprovedApplicationLauncher {
public:
    smithos::core::Result<ApprovedLaunchSubmission> requestLaunch(
        const ApplicationLaunchRequest&,
        const smithos::ipc::DBusCallContext&) override {
        ++nextApprovalId_;
        return ApprovedLaunchSubmission{
            "approval-lifecycle-" + std::to_string(nextApprovalId_)};
    }
private:
    std::uint64_t nextApprovalId_ = 0;
};

class FakeProbe final : public IProcessIncarnationProbe {
public:
    ProcessIncarnationStatus inspect(
        const ProcessIncarnation& process) override {
        inspected.push_back(process);
        return status;
    }
    ProcessIncarnationStatus status = ProcessIncarnationStatus::Unknown;
    std::vector<ProcessIncarnation> inspected;
};

struct Fixture {
    Fixture() {
        auto id = ApplicationId::parse("org.example.Lifecycle");
        auto correlation = LaunchCorrelationId::parse("lifecycle-1");
        EXPECT_TRUE(id.ok());
        EXPECT_TRUE(correlation.ok());
        appId = id.value();
        correlationId = correlation.value();
        EXPECT_TRUE(registry.replaceSnapshot({ApplicationMetadata{
            appId, "Lifecycle", "/usr/share/applications/lifecycle.desktop", true, 0}}).ok());
        auto caller = smithos::ipc::DBusCallContext{};
        caller.sender = ":1.9";
        caller.userId = static_cast<std::uint32_t>(getuid());
        caller.processId = static_cast<std::uint32_t>(getpid());
        caller.hasUnixUser = true;
        caller.hasUnixProcess = true;
        auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
        EXPECT_TRUE(startTime.ok());
        if (startTime.ok()) caller.processStartTimeTicks = startTime.value();
        auto pending = coordinator.requestLaunch({appId, correlationId}, caller);
        EXPECT_TRUE(pending.ok());
        EXPECT_TRUE(coordinator.markStarting(pending.value().executionId, 9).ok());
        EXPECT_TRUE(coordinator.markRunning(pending.value().executionId, {4567, 98765}).ok());
        executionId = pending.value().executionId;
    }

    ApplicationRegistry registry;
    FakeLauncher launcher;
    ApplicationExecutionCoordinator coordinator{registry, launcher};
    ApplicationId appId = ApplicationId::parse("org.example.Lifecycle").value();
    LaunchCorrelationId correlationId = LaunchCorrelationId::parse("lifecycle-1").value();
    std::uint64_t executionId = 0;
};
}

TEST(ApplicationLifecycleMonitorTest, UnknownAndLiveProcessesRemainTracked) {
    Fixture fixture;
    FakeProbe probe;
    ApplicationLifecycleMonitor monitor(fixture.coordinator, probe);

    EXPECT_EQ(monitor.reconcile(), 0u);
    EXPECT_EQ(probe.inspected.size(), 1u);
    EXPECT_EQ(fixture.coordinator.find(fixture.executionId).value().state,
              ApplicationExecutionState::Running);

    probe.status = ProcessIncarnationStatus::SameProcess;
    EXPECT_EQ(monitor.reconcile(), 0u);
    EXPECT_EQ(fixture.coordinator.find(fixture.executionId).value().state,
              ApplicationExecutionState::Running);
}

TEST(ApplicationLifecycleMonitorTest, GoneOrReusedPidClosesOriginalIncarnation) {
    Fixture fixture;
    FakeProbe probe;
    probe.status = ProcessIncarnationStatus::GoneOrReused;
    ApplicationLifecycleMonitor monitor(fixture.coordinator, probe);

    EXPECT_EQ(monitor.reconcile(), 1u);
    auto execution = fixture.coordinator.find(fixture.executionId);
    ASSERT_TRUE(execution.ok());
    EXPECT_EQ(execution.value().state, ApplicationExecutionState::Exited);
    EXPECT_EQ(execution.value().process.pid, 4567);
    EXPECT_EQ(execution.value().process.startTimeTicks, 98765u);
    EXPECT_EQ(monitor.reconcile(), 0u);
}

TEST(ApplicationLifecycleMonitorTest, BoundsEachPassAndEventuallyVisitsAllExecutions) {
    Fixture fixture;
    auto caller = smithos::ipc::DBusCallContext{};
    caller.sender = ":1.9";
    caller.userId = static_cast<std::uint32_t>(getuid());
    caller.processId = static_cast<std::uint32_t>(getpid());
    caller.hasUnixUser = true;
    caller.hasUnixProcess = true;
    auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
    ASSERT_TRUE(startTime.ok());
    caller.processStartTimeTicks = startTime.value();

    for (std::uint64_t index = 0; index < 299; ++index) {
        auto pending = fixture.coordinator.requestLaunch(
            {fixture.appId, fixture.correlationId}, caller);
        ASSERT_TRUE(pending.ok());
        ASSERT_TRUE(fixture.coordinator.markStarting(
            pending.value().executionId, static_cast<std::uint32_t>(index + 10)).ok());
        ASSERT_TRUE(fixture.coordinator.markRunning(
            pending.value().executionId,
            {static_cast<pid_t>(5000 + index), 100000 + index}).ok());
    }

    FakeProbe probe;
    ApplicationLifecycleMonitor monitor(fixture.coordinator, probe);
    EXPECT_EQ(monitor.reconcile(), 0u);
    EXPECT_EQ(probe.inspected.size(),
              ApplicationLifecycleMonitor::kMaximumInspectionsPerPass);

    const std::set<pid_t> firstPassPids = [&]() {
        std::set<pid_t> values;
        for (const auto& process : probe.inspected) values.insert(process.pid);
        return values;
    }();

    probe.inspected.clear();
    EXPECT_EQ(monitor.reconcile(), 0u);
    EXPECT_EQ(probe.inspected.size(),
              ApplicationLifecycleMonitor::kMaximumInspectionsPerPass);

    std::set<pid_t> visited = firstPassPids;
    for (const auto& process : probe.inspected) visited.insert(process.pid);
    EXPECT_EQ(visited.size(), 300u);
}
