#pragma once

#include <string>
#include <chrono>
#include <memory>
#include <mutex>
#include <fstream>

#include "smithos/core/error.hpp"
#include "smithos/storage/database.hpp"

namespace smithos::security {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::core::ErrorCategory;

enum class AuditEventType {
    AuthorizationRequest,
    AuthorizationGranted,
    AuthorizationDenied,
    ToolExecution,
    ToolSuccess,
    ToolFailure,
    PolicyChange,
    UserLogin,
    UserLogout,
    SystemEvent
};

struct AuditRecord {
    std::string id;
    AuditEventType type;
    std::chrono::system_clock::time_point timestamp;
    std::string userId;
    std::string toolName;
    std::string operation;
    std::string details;
    bool success;
    std::string errorMessage;
};

class AuditLogger {
public:
    AuditLogger() = default;
    ~AuditLogger() = default;

    AuditLogger(const AuditLogger&) = delete;
    AuditLogger& operator=(const AuditLogger&) = delete;

    Result<void> initialize(const std::string& dbPath);
    void shutdown();

    Result<void> log(const AuditRecord& record);
    Result<void> logAuthorizationRequest(const std::string& requestId, const std::string& userId,
                                          const std::string& toolName, const std::string& operation,
                                          const std::string& details, bool granted);
    Result<void> logToolExecution(const std::string& userId, const std::string& toolName,
                                   const std::string& operation, const std::string& details,
                                   bool success, const std::string& errorMessage = "");
    Result<void> logPolicyChange(const std::string& userId, const std::string& toolName,
                                  const std::string& oldPolicy, const std::string& newPolicy);

    Result<std::vector<AuditRecord>> query(const std::string& userId = "",
                                           const std::string& toolName = "",
                                           AuditEventType type = AuditEventType::AuthorizationRequest,
                                           int limit = 100, int offset = 0);

private:
    std::unique_ptr<smithos::storage::Database> db_;
    std::mutex mutex_;
    std::string generateId();

    Result<void> createTables();
};

}
