#include <gtest/gtest.h>
#include <smithos/core/config.hpp>
#include <filesystem>

using namespace smithos::core;

TEST(ConfigTest, SetAndGet) {
    Config cfg;
    ASSERT_TRUE(cfg.set("name", nlohmann::json("smithos")).ok());
    ASSERT_TRUE(cfg.set("port", 8080).ok());

    auto name = cfg.get<std::string>("name");
    ASSERT_TRUE(name.ok());
    EXPECT_EQ(name.value(), "smithos");

    auto port = cfg.get<int>("port");
    ASSERT_TRUE(port.ok());
    EXPECT_EQ(port.value(), 8080);
}

TEST(ConfigTest, GetMissingKeyReturnsError) {
    Config cfg;
    auto val = cfg.get<std::string>("does_not_exist");
    EXPECT_FALSE(val.ok());
    EXPECT_EQ(val.error().category(), ErrorCategory::NotFound);
}

TEST(ConfigTest, GetWrongTypeReturnsError) {
    Config cfg;
    ASSERT_TRUE(cfg.set("count", 5).ok());
    auto val = cfg.get<std::string>("count");
    EXPECT_FALSE(val.ok());
    EXPECT_EQ(val.error().category(), ErrorCategory::InvalidArgument);
}

TEST(ConfigTest, HasKey) {
    Config cfg;
    EXPECT_FALSE(cfg.has("foo"));
    ASSERT_TRUE(cfg.set("foo", true).ok());
    EXPECT_TRUE(cfg.has("foo"));
}

TEST(ConfigTest, SupportsNestedDottedPaths) {
    Config cfg;
    ASSERT_TRUE(cfg.set("security.policies.filesystem.read", "allow").ok());

    auto value = cfg.get<std::string>("security.policies.filesystem.read");
    ASSERT_TRUE(value.ok());
    EXPECT_EQ(value.value(), "allow");
    EXPECT_TRUE(cfg.has("security.policies.filesystem.read"));
}

TEST(ConfigTest, RejectsDottedPathConflictingWithScalar) {
    Config cfg;
    ASSERT_TRUE(cfg.set("security", true).ok());

    auto result = cfg.set("security.policies", nlohmann::json::object());
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), ErrorCategory::InvalidArgument);
}

TEST(ConfigTest, LoadAndSaveRoundTrip) {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_config_test.json";

    Config cfg;
    ASSERT_TRUE(cfg.set("app", nlohmann::json{{"name", "smithos"}, {"version", 1}}).ok());
    ASSERT_TRUE(cfg.save(tmp.string()).ok());

    Config cfg2;
    ASSERT_TRUE(cfg2.load(tmp.string()).ok());
    auto app = cfg2.get<nlohmann::json>("app");
    ASSERT_TRUE(app.ok());
    EXPECT_EQ(app.value()["name"], "smithos");
    EXPECT_EQ(app.value()["version"], 1);

    fs::remove(tmp);
}
