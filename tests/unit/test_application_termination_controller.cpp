#include <gtest/gtest.h>
#include <unistd.h>
#include <signal.h>
#include <vector>

#include "smithos/runtime/application_termination_controller.hpp"

using namespace smithos::runtime;

namespace {
class FakeLauncher final : public IApprovedApplicationLauncher {
public:
    smithos::core::Result<ApprovedLaunchSubmission> requestLaunch(
        const ApplicationLaunchRequest&, const smithos::ipc::DBusCallContext&) override {
        return ApprovedLaunchSubmission{"approval-termination"};
    }
};
class FakeTerminator final : public IApplicationProcessTerminator {
public:
    smithos::core::Result<void> terminate(
        ProcessIncarnation process, int signalNumber) override {
        observed = process; signal = signalNumber; ++calls;
        if (fail) return smithos::core::SmithError(
            smithos::core::ErrorCategory::Io, 5, "simulated signal failure");
        return {};
    }
    bool fail = false;
    int calls = 0;
    int signal = 0;
    ProcessIncarnation observed;
};
struct Fixture {
    Fixture() {
        auto app = ApplicationId::parse("org.example.Termination").value();
        auto correlation = LaunchCorrelationId::parse("terminate-1").value();
        EXPECT_TRUE(registry.replaceSnapshot({ApplicationMetadata{
            app, "Termination", "/usr/share/applications/termination.desktop", true, 0}}).ok());
        smithos::ipc::DBusCallContext caller;
        caller.sender = ":1.10";
        caller.userId = static_cast<std::uint32_t>(getuid());
        caller.processId = static_cast<std::uint32_t>(getpid());
        caller.hasUnixUser = true; caller.hasUnixProcess = true;
        auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), getuid());
        EXPECT_TRUE(startTime.ok());
        if (startTime.ok()) caller.processStartTimeTicks = startTime.value();
        auto pending = coordinator.requestLaunch({app, correlation}, caller);
        EXPECT_TRUE(pending.ok());
        EXPECT_TRUE(coordinator.markStarting(pending.value().executionId, 11).ok());
        EXPECT_TRUE(coordinator.markRunning(pending.value().executionId, {5678, 123456}).ok());
        id = pending.value().executionId;
    }
    ApplicationRegistry registry;
    FakeLauncher launcher;
    ApplicationExecutionCoordinator coordinator{registry, launcher};
    std::uint64_t id = 0;
};
}

TEST(ApplicationTerminationControllerTest, SendsSignalForExactTrackedIncarnation) {
    Fixture f; FakeTerminator terminator;
    ApplicationTerminationController controller(f.coordinator, terminator);
    auto result = controller.terminate(f.id, SIGTERM);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().state, ApplicationExecutionState::StopPending);
    EXPECT_EQ(terminator.observed.pid, 5678);
    EXPECT_EQ(terminator.observed.startTimeTicks, 123456u);
    EXPECT_EQ(terminator.signal, SIGTERM);
    EXPECT_EQ(terminator.calls, 1);
}
TEST(ApplicationTerminationControllerTest, FailedSignalRemainsRetryable) {
    Fixture f; FakeTerminator terminator; terminator.fail = true;
    ApplicationTerminationController controller(f.coordinator, terminator);
    EXPECT_FALSE(controller.terminate(f.id).ok());
    EXPECT_EQ(f.coordinator.find(f.id).value().state,
              ApplicationExecutionState::StopPending);
    terminator.fail = false;
    EXPECT_TRUE(controller.terminate(f.id).ok());
    EXPECT_EQ(terminator.calls, 2);
}
TEST(ApplicationTerminationControllerTest, RejectsInvalidSignalWithoutStateChange) {
    Fixture f; FakeTerminator terminator;
    ApplicationTerminationController controller(f.coordinator, terminator);
    EXPECT_FALSE(controller.terminate(f.id, 0).ok());
    EXPECT_EQ(f.coordinator.find(f.id).value().state,
              ApplicationExecutionState::Running);
    EXPECT_EQ(terminator.calls, 0);
}
TEST(ApplicationTerminationControllerTest, RejectsTerminalExecution) {
    Fixture f; FakeTerminator terminator;
    ApplicationTerminationController controller(f.coordinator, terminator);
    ASSERT_TRUE(f.coordinator.markExited(f.id).ok());
    EXPECT_FALSE(controller.terminate(f.id).ok());
    EXPECT_EQ(terminator.calls, 0);
}
