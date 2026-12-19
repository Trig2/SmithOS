#include <gtest/gtest.h>
#include <cerrno>

#include "smithos/runtime/application_isolation.hpp"

using namespace smithos::runtime;

TEST(ApplicationIsolationTest, RejectsUnknownIsolationLevel) {
    ApplicationIsolationProfile profile;
    profile.profileId = "invalid-level";
    profile.level = static_cast<ApplicationIsolationLevel>(0xff);
    profile.limits.memoryMaxBytes = 512ULL * 1024 * 1024;
    profile.limits.cpuQuotaMicros = 50000;
    profile.limits.tasksMax = 128;
    profile.limits.fileSizeMaxBytes = 1024ULL * 1024 * 1024;
    EXPECT_FALSE(validateIsolationProfile(profile).ok());
}

TEST(ApplicationIsolationTest, AcceptsBoundedResourceConstrainedProfile) {
    ApplicationIsolationProfile profile;
    profile.profileId = "desktop.default";
    profile.level = ApplicationIsolationLevel::ResourceConstrained;
    profile.limits.memoryMaxBytes = 512ULL * 1024 * 1024;
    profile.limits.cpuQuotaMicros = 50000;
    profile.limits.cpuPeriodMicros = 100000;
    profile.limits.tasksMax = 128;
    profile.limits.fileSizeMaxBytes = 1024ULL * 1024 * 1024;
    EXPECT_TRUE(validateIsolationProfile(profile).ok());
}
TEST(ApplicationIsolationTest, RejectsIncompleteOrOutOfRangeLimits) {
    ApplicationIsolationProfile profile;
    profile.profileId = "desktop.default";
    profile.level = ApplicationIsolationLevel::ResourceConstrained;
    EXPECT_FALSE(validateIsolationProfile(profile).ok());
    profile.limits.memoryMaxBytes = 512ULL * 1024 * 1024;
    profile.limits.cpuQuotaMicros = 50000;
    profile.limits.tasksMax = 128;
    profile.limits.fileSizeMaxBytes = 1024ULL * 1024 * 1024;
    EXPECT_TRUE(validateIsolationProfile(profile).ok());
    profile.limits.memoryMaxBytes = 1;
    EXPECT_FALSE(validateIsolationProfile(profile).ok());
}
TEST(ApplicationIsolationTest, ResourceConstrainedProfileRequiresNoNewPrivileges) {
    ApplicationIsolationProfile profile;
    profile.profileId = "desktop.default";
    profile.level = ApplicationIsolationLevel::ResourceConstrained;
    profile.limits.memoryMaxBytes = 512ULL * 1024 * 1024;
    profile.limits.cpuQuotaMicros = 50000;
    profile.limits.tasksMax = 128;
    profile.limits.fileSizeMaxBytes = 1024ULL * 1024 * 1024;
    profile.requireNoNewPrivileges = false;
    EXPECT_FALSE(validateIsolationProfile(profile).ok());
    profile.requireNoNewPrivileges = true;
    EXPECT_TRUE(validateIsolationProfile(profile).ok());
}

TEST(ApplicationIsolationTest, RestrictedProfileRequiresHardeningFlags) {
    ApplicationIsolationProfile profile;
    profile.profileId = "restricted";
    profile.level = ApplicationIsolationLevel::Restricted;
    profile.limits.memoryMaxBytes = 512ULL * 1024 * 1024;
    profile.limits.cpuQuotaMicros = 50000;
    profile.limits.tasksMax = 128;
    profile.limits.fileSizeMaxBytes = 1024ULL * 1024 * 1024;
    profile.requirePrivateTmp = true;
    profile.requireNoNewPrivileges = false;
    EXPECT_FALSE(validateIsolationProfile(profile).ok());
    profile.requireNoNewPrivileges = true;
    EXPECT_TRUE(validateIsolationProfile(profile).ok());
}
TEST(ApplicationIsolationTest, UnavailableBackendAlwaysFailsClosed) {
    UnavailableApplicationIsolationEnforcer enforcer;
    ApplicationIsolationProfile profile;
    profile.profileId = "desktop.default";
    profile.level = ApplicationIsolationLevel::ResourceConstrained;
    profile.limits.memoryMaxBytes = 512ULL * 1024 * 1024;
    profile.limits.cpuQuotaMicros = 50000;
    profile.limits.tasksMax = 128;
    profile.limits.fileSizeMaxBytes = 1024ULL * 1024 * 1024;
    auto result = enforcer.enforceForLaunch(profile, 1000, "session-1");
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.error().code(), ENOTSUP);
}
TEST(ApplicationIsolationTest, RejectsRootAndMissingSession) {
    UnavailableApplicationIsolationEnforcer enforcer;
    ApplicationIsolationProfile profile;
    profile.profileId = "none";
    EXPECT_FALSE(enforcer.enforceForLaunch(profile, 0, "session-1").ok());
    EXPECT_FALSE(enforcer.enforceForLaunch(profile, 1000, "").ok());
}

TEST(ApplicationIsolationTest, RejectsInvalidProfileIdentifiers) {
    ApplicationIsolationProfile profile;
    profile.profileId = "";
    EXPECT_FALSE(validateIsolationProfile(profile).ok());

    profile.profileId = std::string(129, 'a');
    EXPECT_FALSE(validateIsolationProfile(profile).ok());

    profile.profileId = "desktop/unsafe";
    EXPECT_FALSE(validateIsolationProfile(profile).ok());

    profile.profileId = "desktop.default_v2";
    EXPECT_TRUE(validateIsolationProfile(profile).ok());
}

TEST(ApplicationIsolationTest, UnisolatedProfileCannotDeclareResourceLimits) {
    ApplicationIsolationProfile profile;
    profile.profileId = "desktop.unisolated";
    profile.level = ApplicationIsolationLevel::None;
    EXPECT_TRUE(validateIsolationProfile(profile).ok());

    profile.limits.tasksMax = 1;
    EXPECT_FALSE(validateIsolationProfile(profile).ok());
}

TEST(ApplicationIsolationTest, RestrictedProfileRequiresPrivateTmp) {
    ApplicationIsolationProfile profile;
    profile.profileId = "desktop.restricted";
    profile.level = ApplicationIsolationLevel::Restricted;
    profile.limits.memoryMaxBytes = 512ULL * 1024 * 1024;
    profile.limits.cpuQuotaMicros = 50000;
    profile.limits.cpuPeriodMicros = 100000;
    profile.limits.tasksMax = 128;
    profile.limits.fileSizeMaxBytes = 1024ULL * 1024 * 1024;
    profile.requireNoNewPrivileges = true;
    EXPECT_FALSE(validateIsolationProfile(profile).ok());

    profile.requirePrivateTmp = true;
    EXPECT_TRUE(validateIsolationProfile(profile).ok());
}
