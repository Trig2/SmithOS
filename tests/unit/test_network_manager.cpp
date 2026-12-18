#include <smithos/managers/manager_service.hpp>
#include <gtest/gtest.h>
#include <smithos/managers/network_manager.hpp>
#include <smithos/security/security_runtime.hpp>

using namespace smithos::managers;
static void setupTest() {
    ManagerService::setUseSystemBus(false);
    ManagerService::setDbusNameRegistrationEnabled(false);
}

TEST(NetworkManagerTest, CreateAndInitialize) {
    setupTest();
    NetworkManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    EXPECT_TRUE(mgr.isHealthy());
    ASSERT_TRUE(mgr.stop().ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(NetworkManagerTest, ListInterfaces) {
    setupTest();
    NetworkManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.listInterfaces();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& iface : result.value()) {
        EXPECT_FALSE(iface.empty());
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(NetworkManagerTest, GetInterfaceInfo) {
    setupTest();
    NetworkManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listInterfaces();
    ASSERT_TRUE(listResult.ok());
    ASSERT_GT(listResult.value().size(), 0);

    std::string firstIface = listResult.value()[0];
    auto result = mgr.getInterfaceInfo(firstIface);
    ASSERT_TRUE(result.ok());
    EXPECT_NE(result.value().find(firstIface), std::string::npos);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(NetworkManagerTest, GetDnsServers) {
    setupTest();
    NetworkManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getDnsServers();
    ASSERT_TRUE(result.ok());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(NetworkManagerTest, GetConnectionInfo) {
    setupTest();
    NetworkManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listInterfaces();
    ASSERT_TRUE(listResult.ok());
    ASSERT_GT(listResult.value().size(), 0);

    std::string firstIface = listResult.value()[0];
    auto result = mgr.getConnectionInfo(firstIface);
    ASSERT_TRUE(result.ok());
    EXPECT_NE(result.value().find(firstIface), std::string::npos);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(NetworkManagerTest, RegistersApprovalExecutorsForEveryMutation) {
    setupTest();
    smithos::security::SecurityRuntime security;
    NetworkManager mgr;
    mgr.setSecurityRuntime(&security);
    ASSERT_TRUE(mgr.initialize().ok());

    const auto duplicateExecutor = [](
        const std::vector<smithos::ipc::DBusValue>&) -> smithos::core::Result<void> {
        return smithos::core::Result<void>(smithos::core::SmithError::Ok());
    };
    EXPECT_FALSE(security.registerApprovedOperation("network.interface.up", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("network.interface.down", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("network.static_ip", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("network.dhcp", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("network.dns", duplicateExecutor).ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}
