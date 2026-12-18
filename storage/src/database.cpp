#include "smithos/storage/database.hpp"
#include "smithos/core/error.hpp"

namespace smithos::storage {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

Database::Database() = default;

Database::~Database() {
    close();
}

Result<void> Database::open(const std::string& path) {
    if (db_) {
        close();
    }
    int rc = sqlite3_open(path.c_str(), &db_);
    if (rc != SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "failed to allocate database handle";
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return Result<void>(SmithError(ErrorCategory::Database, rc, msg));
    }
    // Enable foreign keys by default.
    sqlite3_exec(db_, "PRAGMA foreign_keys = ON;", nullptr, nullptr, nullptr);
    return Result<void>(SmithError::Ok());
}

void Database::close() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

Result<void> Database::execute(const std::string& sql) {
    if (!db_) {
        return Result<void>(SmithError(ErrorCategory::Database, 0,
            "database is not open"));
    }
    char* errmsg = nullptr;
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &errmsg);
    std::string msg = errmsg ? errmsg : "unknown error";
    sqlite3_free(errmsg);
    if (rc != SQLITE_OK) {
        return Result<void>(SmithError(ErrorCategory::Database, rc, msg));
    }
    return Result<void>(SmithError::Ok());
}

}
