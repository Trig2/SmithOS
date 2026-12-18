#include <smithos/managers/manager_service.hpp>
#include <gtest/gtest.h>
#include <smithos/managers/application_manager.hpp>
#include <smithos/security/security_runtime.hpp>

using namespace smithos::managers;
static void setupTest() {
    ManagerService::setUseSystemBus(false);
    ManagerService::setDbusNameRegistrationEnabled(false);
}

TEST(ApplicationManagerTest, CreateAndInitialize) {
    setupTest();
    ApplicationManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    EXPECT_TRUE(mgr.isHealthy());
    ASSERT_TRUE(mgr.stop().ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(ApplicationManagerTest, ListApplications) {
    setupTest();
    ApplicationManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.listApplications();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& app : result.value()) {
        EXPECT_FALSE(app.id.empty());
        EXPECT_FALSE(app.name.empty());
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ApplicationManagerTest, GetApplicationInfo) {
    setupTest();
    ApplicationManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listApplications();
    ASSERT_TRUE(listResult.ok());
    ASSERT_GT(listResult.value().size(), 0);

    std::string firstId = listResult.value()[0].id;
    auto result = mgr.getApplicationInfo(firstId);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().id, firstId);
    EXPECT_FALSE(result.value().name.empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ApplicationManagerTest, GetInstalledPackages) {
    setupTest();
    ApplicationManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getInstalledPackages();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& pkg : result.value()) {
        EXPECT_FALSE(pkg.empty());
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ApplicationManagerTest, LaunchInvalidApplication) {
    setupTest();
    ApplicationManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.launchApplication("nonexistent_application_xyz");
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::Permission);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ApplicationManagerTest, RegistersApprovalExecutorsForLaunchAndTermination) {
    setupTest();
    smithos::security::SecurityRuntime security;
    ApplicationManager mgr;
    mgr.setSecurityRuntime(&security);
    ASSERT_TRUE(mgr.initialize().ok());

    const auto duplicateExecutor = [](
        const std::vector<smithos::ipc::DBusValue>&) -> smithos::core::Result<void> {
        return smithos::core::Result<void>(smithos::core::SmithError::Ok());
    };

    EXPECT_FALSE(security.registerApprovedOperation("application.launch", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("application.terminate", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("application.install", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("application.remove", duplicateExecutor).ok());

    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(ApplicationManagerTest, DirectPackageMutationsRequireApproval) {
    setupTest();
    ApplicationManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    auto install = mgr.installPackage("example-package");
    ASSERT_FALSE(install.ok());
    EXPECT_EQ(install.error().category(), smithos::core::ErrorCategory::Permission);
    auto remove = mgr.removePackage("example-package");
    ASSERT_FALSE(remove.ok());
    EXPECT_EQ(remove.error().category(), smithos::core::ErrorCategory::Permission);
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(ApplicationManagerTest, RejectsDesktopIdsThatCouldEscapeApplicationDirectories) {
    setupTest();
    ApplicationManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    EXPECT_FALSE(mgr.getApplicationInfo("../outside").ok());
    EXPECT_FALSE(mgr.getApplicationInfo("../../etc/passwd").ok());
    EXPECT_FALSE(mgr.getApplicationInfo("nested/app").ok());
    EXPECT_FALSE(mgr.getApplicationInfo("").ok());

    ASSERT_TRUE(mgr.shutdown().ok());
}
