#include <smithos/managers/manager_service.hpp>
#include <gtest/gtest.h>
#include <smithos/managers/service_manager.hpp>

using namespace smithos::managers;
static void setupTest() {
    ManagerService::setUseSystemBus(false);
    ManagerService::setDbusNameRegistrationEnabled(false);
}

TEST(ServiceManagerTest, CreateAndInitialize) {
    setupTest();
    ServiceManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    EXPECT_TRUE(mgr.isHealthy());
    ASSERT_TRUE(mgr.stop().ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(ServiceManagerTest, ListServices) {
    setupTest();
    ServiceManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.listServices();
    ASSERT_TRUE(result.ok());

    if (!result.value().empty()) {
        for (const auto& svc : result.value()) {
            EXPECT_FALSE(svc.name.empty());
            EXPECT_FALSE(svc.state.empty());
        }
    }

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ServiceManagerTest, GetServiceInfo) {
    setupTest();
    ServiceManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listServices();
    ASSERT_TRUE(listResult.ok());

    if (listResult.value().empty()) {
        SUCCEED() << "No systemd services available in test environment";
        ASSERT_TRUE(mgr.stop().ok());
        return;
    }

    std::string firstName = listResult.value()[0].name;
    auto result = mgr.getServiceInfo(firstName);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().name, firstName);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ServiceManagerTest, GetServiceLogs) {
    setupTest();
    ServiceManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listServices();
    ASSERT_TRUE(listResult.ok());

    if (listResult.value().empty()) {
        SUCCEED() << "No systemd services available in test environment";
        ASSERT_TRUE(mgr.stop().ok());
        return;
    }

    std::string firstName = listResult.value()[0].name;
    auto result = mgr.getServiceLogs(firstName, 10);
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().empty());

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ServiceManagerTest, GetServiceStatus) {
    setupTest();
    ServiceManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto listResult = mgr.listServices();
    ASSERT_TRUE(listResult.ok());

    if (listResult.value().empty()) {
        SUCCEED() << "No systemd services available in test environment";
        ASSERT_TRUE(mgr.stop().ok());
        return;
    }

    std::string firstName = listResult.value()[0].name;
    auto result = mgr.getServiceStatus(firstName);
    ASSERT_TRUE(result.ok());
    EXPECT_NE(result.value().find(firstName), std::string::npos);

    ASSERT_TRUE(mgr.stop().ok());
}

TEST(ServiceManagerTest, InvalidService) {
    setupTest();
    ServiceManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    auto result = mgr.getServiceInfo("nonexistent_service_xyz.service");
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::NotFound);

    ASSERT_TRUE(mgr.stop().ok());
}
