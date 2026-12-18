#include <gtest/gtest.h>

#include "smithos/runtime/backend_composition.hpp"

TEST(BackendCompositionTest, CreatesSecurityAndAllDefaultManagerServices) {
    const auto services = smithos::runtime::BackendComposition::createDefaultServices();

    ASSERT_EQ(services.size(), 8u);
    EXPECT_EQ(services[0]->id(), "security");

    bool hasFilesystem = false;
    bool hasApplications = false;
    bool hasProcesses = false;
    bool hasServices = false;
    bool hasHardware = false;
    bool hasNetwork = false;
    bool hasPower = false;

    for (const auto& service : services) {
        ASSERT_NE(service, nullptr);
        const auto& id = service->id();
        hasFilesystem |= id == "filesystem";
        hasApplications |= id == "applications";
        hasProcesses |= id == "processes";
        hasServices |= id == "services";
        hasHardware |= id == "hardware";
        hasNetwork |= id == "network";
        hasPower |= id == "power";
    }

    EXPECT_TRUE(hasFilesystem);
    EXPECT_TRUE(hasApplications);
    EXPECT_TRUE(hasProcesses);
    EXPECT_TRUE(hasServices);
    EXPECT_TRUE(hasHardware);
    EXPECT_TRUE(hasNetwork);
    EXPECT_TRUE(hasPower);
}

TEST(BackendCompositionTest, SecurityStartsBeforeManagers) {
    const auto services = smithos::runtime::BackendComposition::createDefaultServices();

    ASSERT_EQ(services.size(), 8u);
    EXPECT_LT(services.front()->startupOrder(), services.back()->startupOrder());
    EXPECT_EQ(services.front()->startupOrder(), -100);
    EXPECT_EQ(services.back()->startupOrder(), 100);
}
