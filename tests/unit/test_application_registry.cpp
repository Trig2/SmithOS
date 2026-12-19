#include <gtest/gtest.h>
#include <stdexcept>
#include <utility>

#include "smithos/runtime/application_registry.hpp"

using namespace smithos::runtime;

namespace {
ApplicationMetadata metadata(const std::string& id, const std::string& name) {
    auto parsed = ApplicationId::parse(id);
    if (!parsed.ok()) throw std::runtime_error("invalid test application ID");
    return ApplicationMetadata{
        std::move(parsed.value()), name,
        "/usr/share/applications/" + id + ".desktop", true, 999
    };
}
}

TEST(ApplicationRegistryTest, ReplacesSnapshotAtomicallyAndAssignsGeneration) {
    ApplicationRegistry registry;
    auto first = registry.replaceSnapshot({
        metadata("org.example.Editor", "Editor"),
        metadata("org.example.Terminal", "Terminal")
    });
    ASSERT_TRUE(first.ok());
    EXPECT_EQ(first.value(), 1u);
    EXPECT_EQ(registry.size(), 2u);

    auto found = registry.find(ApplicationId::parse("org.example.Editor").value());
    ASSERT_TRUE(found.ok());
    EXPECT_EQ(found.value().revision, 1u);
    EXPECT_EQ(found.value().displayName, "Editor");

    auto second = registry.replaceSnapshot({metadata("org.example.Editor", "New Editor")});
    ASSERT_TRUE(second.ok());
    EXPECT_EQ(second.value(), 2u);
    EXPECT_EQ(registry.size(), 1u);
    EXPECT_EQ(registry.find(ApplicationId::parse("org.example.Editor").value()).value().revision, 2u);
}

TEST(ApplicationRegistryTest, RejectsDuplicateIdsWithoutChangingCurrentSnapshot) {
    ApplicationRegistry registry;
    ASSERT_TRUE(registry.replaceSnapshot({metadata("org.example.Editor", "Editor")}).ok());

    auto duplicate = registry.replaceSnapshot({
        metadata("org.example.Editor", "One"),
        metadata("org.example.Editor", "Two")
    });
    EXPECT_FALSE(duplicate.ok());
    EXPECT_EQ(duplicate.error().category(), smithos::core::ErrorCategory::InvalidArgument);
    EXPECT_EQ(registry.generation(), 1u);
    EXPECT_EQ(registry.size(), 1u);
    EXPECT_EQ(registry.find(ApplicationId::parse("org.example.Editor").value()).value().displayName, "Editor");
}

TEST(ApplicationRegistryTest, RejectsInvalidMetadataWithoutChangingSnapshot) {
    ApplicationRegistry registry;
    ASSERT_TRUE(registry.replaceSnapshot({metadata("org.example.Editor", "Editor")}).ok());

    auto invalid = metadata("org.example.Bad", "Bad");
    invalid.desktopFilePath = "../outside.desktop";
    EXPECT_FALSE(registry.replaceSnapshot({std::move(invalid)}).ok());
    EXPECT_EQ(registry.generation(), 1u);
    EXPECT_EQ(registry.size(), 1u);
}

TEST(ApplicationRegistryTest, ReportsMissingApplications) {
    ApplicationRegistry registry;
    auto result = registry.find(ApplicationId::parse("org.example.Missing").value());
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::NotFound);
}

TEST(ApplicationRegistryTest, ReturnsStableSortedSnapshot) {
    ApplicationRegistry registry;
    ASSERT_TRUE(registry.replaceSnapshot({
        metadata("org.example.Zed", "Zed"),
        metadata("org.example.Alpha", "Alpha")
    }).ok());

    const auto entries = registry.snapshot();
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].id.value(), "org.example.Alpha");
    EXPECT_EQ(entries[1].id.value(), "org.example.Zed");
}
