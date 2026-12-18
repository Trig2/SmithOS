#include <gtest/gtest.h>
#include <smithos/security/audit_logger.hpp>
#include <filesystem>

using namespace smithos::security;

TEST(AuditLoggerTest, InitializeAndShutdown) {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_audit_test.sqlite";

    AuditLogger logger;
    ASSERT_TRUE(logger.initialize(tmp.string()).ok());
    logger.shutdown();

    fs::remove(tmp);
}

TEST(AuditLoggerTest, LogAuthorizationRequest) {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_audit_test2.sqlite";

    AuditLogger logger;
    ASSERT_TRUE(logger.initialize(tmp.string()).ok());

    auto res = logger.logAuthorizationRequest("req-1", "albert", "filesystem.list", "list", "test details", true);
    ASSERT_TRUE(res.ok());

    res = logger.logAuthorizationRequest("req-2", "albert", "filesystem.delete", "delete", "test details", false);
    ASSERT_TRUE(res.ok());

    logger.shutdown();
    fs::remove(tmp);
}

TEST(AuditLoggerTest, LogToolExecution) {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_audit_test3.sqlite";

    AuditLogger logger;
    ASSERT_TRUE(logger.initialize(tmp.string()).ok());

    auto res = logger.logToolExecution("albert", "filesystem.write", "write", "test file", true);
    ASSERT_TRUE(res.ok());

    res = logger.logToolExecution("albert", "filesystem.delete", "delete", "test file", false, "permission denied");
    ASSERT_TRUE(res.ok());

    logger.shutdown();
    fs::remove(tmp);
}

TEST(AuditLoggerTest, QueryLogs) {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_audit_test4.sqlite";

    AuditLogger logger;
    ASSERT_TRUE(logger.initialize(tmp.string()).ok());

    logger.logAuthorizationRequest("req-1", "albert", "filesystem.list", "list", "test", true);
    logger.logAuthorizationRequest("req-2", "albert", "filesystem.delete", "delete", "test", false);
    logger.logToolExecution("albert", "filesystem.write", "write", "test", true);

    auto results = logger.query("albert", "", AuditEventType::AuthorizationGranted, 10, 0);
    ASSERT_TRUE(results.ok());
    // Check that we get at least the granted record
    EXPECT_GE(results.value().size(), 1);
    bool foundGranted = false;
    for (const auto& r : results.value()) {
        if (r.toolName == "filesystem.list" && r.type == AuditEventType::AuthorizationGranted) {
            foundGranted = true;
            break;
        }
    }
    EXPECT_TRUE(foundGranted);

    results = logger.query("albert", "filesystem.delete", AuditEventType::AuthorizationDenied, 10, 0);
    ASSERT_TRUE(results.ok());
    EXPECT_GE(results.value().size(), 1);
    bool foundDenied = false;
    for (const auto& r : results.value()) {
        if (r.toolName == "filesystem.delete" && r.type == AuditEventType::AuthorizationDenied) {
            foundDenied = true;
            break;
        }
    }
    EXPECT_TRUE(foundDenied);

    results = logger.query("albert", "", AuditEventType::ToolSuccess, 10, 0);
    ASSERT_TRUE(results.ok());
    EXPECT_GE(results.value().size(), 1);
    bool foundSuccess = false;
    for (const auto& r : results.value()) {
        if (r.toolName == "filesystem.write" && r.type == AuditEventType::ToolSuccess) {
            foundSuccess = true;
            break;
        }
    }
    EXPECT_TRUE(foundSuccess);

    results = logger.query("nonexistent", "", AuditEventType::AuthorizationRequest, 10, 0);
    ASSERT_TRUE(results.ok());
    EXPECT_EQ(results.value().size(), 0);

    logger.shutdown();
    fs::remove(tmp);
}
