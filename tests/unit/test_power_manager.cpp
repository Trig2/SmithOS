#include <smithos/managers/manager_service.hpp>
#include <gtest/gtest.h>
#include <smithos/managers/power_manager.hpp>
#include <smithos/security/security_runtime.hpp>

using namespace smithos::managers;
static void setupTest() {
    ManagerService::setUseSystemBus(false);
    ManagerService::setDbusNameRegistrationEnabled(false);
}

TEST(PowerManagerTest, CreateAndInitialize) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    EXPECT_TRUE(mgr.isHealthy());
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, ShutdownRequiresAuthorization) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    auto res = mgr.requestShutdown();
    EXPECT_FALSE(res.ok());
    EXPECT_EQ(res.error().category(), smithos::core::ErrorCategory::Permission);
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(PowerManagerTest, GetBatteryInfo) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getBatteryInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, GetBatteryPercent) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getBatteryPercent();
    if (!result.ok()) {
        EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::NotFound);
        ASSERT_TRUE(mgr.stop().ok());
        return;
    }
    EXPECT_GE(result.value(), 0);
    EXPECT_LE(result.value(), 100);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, GetBatteryState) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getBatteryState();
    if (!result.ok()) {
        EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::NotFound);
        ASSERT_TRUE(mgr.stop().ok());
        return;
    }
    EXPECT_FALSE(result.value().empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, GetTimeRemaining) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getTimeRemaining();
    if (!result.ok()) {
        EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::NotFound);
        ASSERT_TRUE(mgr.stop().ok());
        return;
    }
    EXPECT_GE(result.value(), -1);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, IsOnBattery) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.isOnBattery();
    ASSERT_TRUE(result.ok());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, GetBrightness) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getBrightness();
    if (!result.ok()) {
        EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::NotFound);
        ASSERT_TRUE(mgr.stop().ok());
        return;
    }
    EXPECT_GE(result.value(), 0);
    EXPECT_LE(result.value(), 100);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, GetPowerProfiles) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getPowerProfiles();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& profile : result.value()) {
        EXPECT_FALSE(profile.empty());
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, SetBrightness) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.setBrightness(50);
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::Permission);
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(PowerManagerTest, RegistersApprovalExecutorsForMutations) {
    setupTest();
    smithos::security::SecurityRuntime security;
    PowerManager mgr;
    mgr.setSecurityRuntime(&security);
    ASSERT_TRUE(mgr.initialize().ok());

    const auto duplicateExecutor = [](
        const std::vector<smithos::ipc::DBusValue>&) -> smithos::core::Result<void> {
        return smithos::core::Result<void>(smithos::core::SmithError::Ok());
    };
    EXPECT_FALSE(security.registerApprovedOperation("power.brightness", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("power.profile", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("power.suspend", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("power.hibernate", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("power.shutdown", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("power.reboot", duplicateExecutor).ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(PowerManagerTest, DirectPowerMutationsRequireApproval) {
    setupTest();
    PowerManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    EXPECT_EQ(mgr.suspend().error().category(), smithos::core::ErrorCategory::Permission);
    EXPECT_EQ(mgr.hibernate().error().category(), smithos::core::ErrorCategory::Permission);
    EXPECT_EQ(mgr.requestShutdown().error().category(), smithos::core::ErrorCategory::Permission);
    EXPECT_EQ(mgr.reboot().error().category(), smithos::core::ErrorCategory::Permission);
    EXPECT_EQ(mgr.setBrightness(40).error().category(), smithos::core::ErrorCategory::Permission);
    EXPECT_EQ(mgr.setPowerProfile("balanced").error().category(), smithos::core::ErrorCategory::Permission);
    ASSERT_TRUE(mgr.shutdown().ok());
}
