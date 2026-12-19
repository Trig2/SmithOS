#include <gtest/gtest.h>

#include "smithos/managers/manager_service.hpp"
#include "smithos/managers/application_manager.hpp"
#include "smithos/runtime/application_catalog.hpp"

using namespace smithos;

TEST(ApplicationCatalogTest, RefreshesRegistryFromTrustedManagerDiscovery) {
    managers::ManagerService::setUseSystemBus(false);
    managers::ManagerService::setDbusNameRegistrationEnabled(false);

    managers::ApplicationManager manager;
    ASSERT_TRUE(manager.initialize().ok());
    ASSERT_TRUE(manager.start().ok());

    runtime::ApplicationRegistry registry;
    auto refreshed = runtime::refreshApplicationRegistry(manager, registry);
    ASSERT_TRUE(refreshed.ok());
    EXPECT_EQ(refreshed.value(), 1u);
    EXPECT_GT(registry.size(), 0u);

    for (const auto& application : registry.snapshot()) {
        EXPECT_FALSE(application.id.value().empty());
        EXPECT_FALSE(application.displayName.empty());
        EXPECT_EQ(application.desktopFilePath.front(), '/');
        EXPECT_EQ(application.revision, 1u);
    }

    EXPECT_TRUE(manager.stop().ok());
    EXPECT_TRUE(manager.shutdown().ok());
}
