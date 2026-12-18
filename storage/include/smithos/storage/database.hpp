#pragma once

#include <string>
#include <functional>
#include <memory>

#include <sqlite3.h>

#include "smithos/core/error.hpp"

namespace smithos::storage {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::core::ErrorCategory;

class Database {
public:
    Database();
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    Result<void> open(const std::string& path);
    void close();
    bool isOpen() const { return db_ != nullptr; }

    sqlite3* handle() { return db_; }
    const sqlite3* handle() const { return db_; }

    Result<void> execute(const std::string& sql);

    template <typename Binder>
    Result<void> execute(const std::string& sql, Binder binder) {
        if (!db_) {
            return Result<void>(SmithError(ErrorCategory::Database, 0,
                "database is not open"));
        }

        sqlite3_stmt* stmt = nullptr;
        int rc = sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            return Result<void>(SmithError(ErrorCategory::Database, rc,
                sqlite3_errmsg(db_)));
        }

        binder(stmt);

        rc = sqlite3_step(stmt);
        int finalizeRc = sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE && rc != SQLITE_OK) {
            return Result<void>(SmithError(ErrorCategory::Database, rc,
                sqlite3_errmsg(db_)));
        }
        if (finalizeRc != SQLITE_OK && finalizeRc != SQLITE_OK) {
            return Result<void>(SmithError(ErrorCategory::Database, finalizeRc,
                sqlite3_errmsg(db_)));
        }
        return Result<void>(SmithError::Ok());
    }

private:
    sqlite3* db_ = nullptr;
};

}
