#include <smithos/managers/manager_service.hpp>
#include <gtest/gtest.h>
#include <smithos/managers/hardware_monitor.hpp>

using namespace smithos::managers;
static void setupTest() {
    ManagerService::setUseSystemBus(false);
    ManagerService::setDbusNameRegistrationEnabled(false);
}

TEST(HardwareMonitorTest, CreateAndInitialize) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    EXPECT_TRUE(mgr.isHealthy());
    ASSERT_TRUE(mgr.stop().ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(HardwareMonitorTest, GetHardwareInfo) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getHardwareInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().cpuModel.empty());
    EXPECT_GT(result.value().cpuCores, 0);
    EXPECT_GT(result.value().totalMemory, 0);
    EXPECT_GT(result.value().storageDevices.size(), 0);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(HardwareMonitorTest, GetNetworkInfo) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getNetworkInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& net : result.value()) {
        EXPECT_FALSE(net.interface.empty());
        EXPECT_FALSE(net.ipAddress.empty());
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(HardwareMonitorTest, GetPowerInfo) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getPowerInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_GE(result.value().batteryPercent, 0);
    EXPECT_LE(result.value().batteryPercent, 100);
    EXPECT_FALSE(result.value().batteryState.empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(HardwareMonitorTest, GetSystemUptime) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getSystemUptime();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(HardwareMonitorTest, GetTemperatureSensors) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getTemperatureSensors();
    ASSERT_TRUE(result.ok());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(HardwareMonitorTest, GetCpuInfo) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getCpuInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(HardwareMonitorTest, GetMemoryInfo) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getMemoryInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(HardwareMonitorTest, GetDiskInfo) {
    setupTest();
    HardwareMonitor mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getDiskInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().empty());

    ASSERT_TRUE(mgr.stop().ok());
}
