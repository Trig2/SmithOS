#include "smithos/security/audit_logger.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <chrono>
#include <random>
#include <sstream>
#include <iomanip>

namespace smithos::security {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

Result<void> AuditLogger::initialize(const std::string& dbPath) {
    std::lock_guard<std::mutex> lock(mutex_);
    db_ = std::make_unique<smithos::storage::Database>();
    auto res = db_->open(dbPath);
    if (!res.ok()) return res;
    return createTables();
}

void AuditLogger::shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_) {
        db_->close();
        db_.reset();
    }
}

Result<void> AuditLogger::createTables() {
    if (!db_) return Result<void>(SmithError(ErrorCategory::Database, 0, "database not initialized"));

    return db_->execute(
        "CREATE TABLE IF NOT EXISTS audit_log ("
        "id TEXT PRIMARY KEY,"
        "type INTEGER NOT NULL,"
        "timestamp INTEGER NOT NULL,"
        "user_id TEXT NOT NULL,"
        "tool_name TEXT NOT NULL,"
        "operation TEXT NOT NULL,"
        "details TEXT,"
        "success INTEGER NOT NULL,"
        "error_message TEXT"
        ")"
    );
}

std::string AuditLogger::generateId() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 15);

    std::stringstream ss;
    ss << std::hex;
    for (int i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) ss << "-";
        ss << dis(gen);
    }
    return ss.str();
}

Result<void> AuditLogger::log(const AuditRecord& record) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return Result<void>(SmithError(ErrorCategory::Database, 0, "database not initialized"));

    auto timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        record.timestamp.time_since_epoch()).count();

    return db_->execute(
        "INSERT INTO audit_log (id, type, timestamp, user_id, tool_name, operation, details, success, error_message) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [&](sqlite3_stmt* stmt) {
            sqlite3_bind_text(stmt, 1, record.id.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 2, static_cast<int>(record.type));
            sqlite3_bind_int64(stmt, 3, timestamp);
            sqlite3_bind_text(stmt, 4, record.userId.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 5, record.toolName.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 6, record.operation.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 7, record.details.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 8, record.success ? 1 : 0);
            sqlite3_bind_text(stmt, 9, record.errorMessage.c_str(), -1, SQLITE_STATIC);
        }
    );
}

Result<void> AuditLogger::logAuthorizationRequest(const std::string& requestId, const std::string& userId,
                                                   const std::string& toolName, const std::string& operation,
                                                   const std::string& details, bool granted) {
    AuditRecord record;
    record.id = requestId.empty() ? generateId() : requestId;
    record.type = granted ? AuditEventType::AuthorizationGranted : AuditEventType::AuthorizationDenied;
    record.timestamp = std::chrono::system_clock::now();
    record.userId = userId;
    record.toolName = toolName;
    record.operation = operation;
    record.details = details;
    record.success = granted;
    return log(record);
}

Result<void> AuditLogger::logToolExecution(const std::string& userId, const std::string& toolName,
                                            const std::string& operation, const std::string& details,
                                            bool success, const std::string& errorMessage) {
    AuditRecord record;
    record.id = generateId();
    record.type = success ? AuditEventType::ToolSuccess : AuditEventType::ToolFailure;
    record.timestamp = std::chrono::system_clock::now();
    record.userId = userId;
    record.toolName = toolName;
    record.operation = operation;
    record.details = details;
    record.success = success;
    record.errorMessage = errorMessage;
    return log(record);
}

Result<void> AuditLogger::logPolicyChange(const std::string& userId, const std::string& toolName,
                                           const std::string& oldPolicy, const std::string& newPolicy) {
    AuditRecord record;
    record.id = generateId();
    record.type = AuditEventType::PolicyChange;
    record.timestamp = std::chrono::system_clock::now();
    record.userId = userId;
    record.toolName = toolName;
    record.operation = "policy_change";
    record.details = "old: " + oldPolicy + "; new: " + newPolicy;
    record.success = true;
    return log(record);
}

Result<std::vector<AuditRecord>> AuditLogger::query(const std::string& userId,
                                                     const std::string& toolName,
                                                     AuditEventType type,
                                                     int limit, int offset) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return Result<std::vector<AuditRecord>>(SmithError(ErrorCategory::Database, 0, "database not initialized"));

    std::string sql = "SELECT id, type, timestamp, user_id, tool_name, operation, details, success, error_message "
                      "FROM audit_log WHERE 1=1";

    std::vector<std::string> params;
    if (!userId.empty()) {
        sql += " AND user_id = ?";
        params.push_back(userId);
    }
    if (!toolName.empty()) {
        sql += " AND tool_name = ?";
        params.push_back(toolName);
    }
    sql += " AND type = ?";
    params.push_back(std::to_string(static_cast<int>(type)));
    sql += " ORDER BY timestamp DESC LIMIT ? OFFSET ?";
    params.push_back(std::to_string(limit));
    params.push_back(std::to_string(offset));

    std::vector<AuditRecord> results;
    sqlite3_stmt* stmt;
    const char* tail;
    int rc = sqlite3_prepare_v2(db_->handle(), sql.c_str(), -1, &stmt, &tail);
    if (rc != SQLITE_OK) {
        return Result<std::vector<AuditRecord>>(SmithError(ErrorCategory::Database, rc, sqlite3_errmsg(db_->handle())));
    }

    for (size_t i = 0; i < params.size(); ++i) {
        sqlite3_bind_text(stmt, i + 1, params[i].c_str(), -1, SQLITE_STATIC);
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        AuditRecord record;
        record.id = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        record.type = static_cast<AuditEventType>(sqlite3_column_int(stmt, 1));
        record.timestamp = std::chrono::system_clock::from_time_t(sqlite3_column_int64(stmt, 2));
        record.userId = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
        record.toolName = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4));
        record.operation = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 5));
        const char* detailsPtr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 6));
        record.details = detailsPtr ? detailsPtr : "";
        record.success = sqlite3_column_int(stmt, 7) != 0;
        const char* errorPtr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 8));
        record.errorMessage = errorPtr ? errorPtr : "";
        results.push_back(std::move(record));
    }

    sqlite3_finalize(stmt);
    return Result<std::vector<AuditRecord>>(std::move(results));
}

}
