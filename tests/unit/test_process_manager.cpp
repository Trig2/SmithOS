#include <smithos/managers/manager_service.hpp>
#include <gtest/gtest.h>
#include <csignal>
#include <sys/prctl.h>
#include <unistd.h>
#include <smithos/managers/process_manager.hpp>
#include <smithos/security/security_runtime.hpp>

using namespace smithos::managers;
static void setupTest() {
    ManagerService::setUseSystemBus(false);
    ManagerService::setDbusNameRegistrationEnabled(false);
}

TEST(ProcessManagerTest, CreateAndInitialize) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    EXPECT_TRUE(mgr.isHealthy());
    ASSERT_TRUE(mgr.stop().ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(ProcessManagerTest, ListProcesses) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.listProcesses();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    bool foundValidProcess = false;
    for (const auto& p : result.value()) {
        if (p.pid > 0 && !p.name.empty()) {
            foundValidProcess = true;
            break;
        }
    }
    EXPECT_TRUE(foundValidProcess);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ProcessManagerTest, GetProcessInfo) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listProcesses();
    ASSERT_TRUE(listResult.ok());
    ASSERT_GT(listResult.value().size(), 0);

    int testPid = listResult.value()[0].pid;
    auto result = mgr.getProcessInfo(testPid);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().pid, testPid);
    EXPECT_FALSE(result.value().name.empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ProcessManagerTest, GetProcessesByUser) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listProcesses();
    ASSERT_TRUE(listResult.ok());
    ASSERT_GT(listResult.value().size(), 0);

    std::string testUser = listResult.value()[0].user;
    auto result = mgr.getProcessesByUser(testUser);
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& p : result.value()) {
        EXPECT_EQ(p.user, testUser);
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ProcessManagerTest, GetProcessesByName) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listProcesses();
    ASSERT_TRUE(listResult.ok());
    ASSERT_GT(listResult.value().size(), 0);

    std::string testName = listResult.value()[0].name;
    auto result = mgr.getProcessesByName(testName);
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& p : result.value()) {
        EXPECT_NE(p.name.find(testName), std::string::npos);
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ProcessManagerTest, StartTerminateProcess) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.startProcess("sleep", {"10"});
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::Permission);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ProcessManagerTest, KillProcess) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.startProcess("sleep", {"10"});
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::Permission);


    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ProcessManagerTest, RejectsInvalidProcessLaunchAndTerminationArguments) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    auto emptyCommand = mgr.startProcess("", {});
    ASSERT_FALSE(emptyCommand.ok());
    EXPECT_EQ(emptyCommand.error().category(), smithos::core::ErrorCategory::Permission);

    auto initProcessTermination = mgr.terminateProcess(1, SIGTERM);
    ASSERT_FALSE(initProcessTermination.ok());
    EXPECT_EQ(initProcessTermination.error().category(), smithos::core::ErrorCategory::Permission);

    auto invalidSignal = mgr.terminateProcess(12345, 0);
    ASSERT_FALSE(invalidSignal.ok());
    EXPECT_EQ(invalidSignal.error().category(), smithos::core::ErrorCategory::Permission);
}

TEST(ProcessManagerTest, RegistersApprovalExecutorsForEveryMutation) {
    setupTest();
    smithos::security::SecurityRuntime security;
    ProcessManager mgr;
    mgr.setSecurityRuntime(&security);
    ASSERT_TRUE(mgr.initialize().ok());

    const auto duplicateExecutor = [](
        const std::vector<smithos::ipc::DBusValue>&) -> smithos::core::Result<void> {
        return smithos::core::Result<void>(smithos::core::SmithError::Ok());
    };

    EXPECT_FALSE(security.registerApprovedOperation("process.start", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("process.terminate", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("process.kill", duplicateExecutor).ok());

    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(ProcessManagerTest, ParsesProcStatWhenProcessNameContainsSpacesAndParentheses) {
    setupTest();
    char originalName[16]{};
    ASSERT_EQ(prctl(PR_GET_NAME, originalName), 0);
    ASSERT_EQ(prctl(PR_SET_NAME, "smith (worker)"), 0);

    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    auto result = mgr.getProcessInfo(static_cast<int>(getpid()));
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().name, "smith (worker)");
    EXPECT_FALSE(result.value().state.empty());
    EXPECT_GT(result.value().startTime, 0);
    EXPECT_GE(result.value().cpuPercent, 0.0);

    ASSERT_EQ(prctl(PR_SET_NAME, originalName), 0);
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(ProcessManagerTest, RejectsNonPositiveProcessIdentifiers) {
    setupTest();
    ProcessManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    auto zero = mgr.getProcessInfo(0);
    ASSERT_FALSE(zero.ok());
    EXPECT_EQ(zero.error().category(), smithos::core::ErrorCategory::InvalidArgument);

    auto negative = mgr.getProcessInfo(-7);
    ASSERT_FALSE(negative.ok());
    EXPECT_EQ(negative.error().category(), smithos::core::ErrorCategory::InvalidArgument);

    ASSERT_TRUE(mgr.shutdown().ok());
}
