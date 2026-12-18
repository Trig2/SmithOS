#pragma once

#include <string>
#include <vector>
#include <map>
#include <optional>
#include <chrono>

#include "smithos/core/error.hpp"
#include "smithos/core/types.hpp"
#include "smithos/storage/database.hpp"

namespace smithos::ai {

struct MemoryEntry {
    std::string key;
    std::string value;
    std::string type;
    Timestamp createdAt;
    Timestamp updatedAt;
    int accessCount = 0;
    std::map<std::string, std::string> metadata;
};

struct MemoryQuery {
    std::string query;
    int limit = 10;
    std::optional<std::string> typeFilter;
};

class MemoryEngine {
public:
    MemoryEngine(std::shared_ptr<smithos::storage::Database> db);
    ~MemoryEngine() = default;

    MemoryEngine(const MemoryEngine&) = delete;
    MemoryEngine& operator=(const MemoryEngine&) = delete;

    Result<void> initialize();
    Result<void> store(const std::string& key, const std::string& value,
                       const std::string& type = "preference");
    Result<MemoryEntry> retrieve(const std::string& key);
    Result<void> update(const std::string& key, const std::string& value);
    Result<void> remove(const std::string& key);
    Result<std::vector<MemoryEntry>> search(const MemoryQuery& query);
    Result<std::vector<MemoryEntry>> getByType(const std::string& type);
    Result<void> setPreference(const std::string& key, const std::string& value);
    Result<std::string> getPreference(const std::string& key, const std::string& defaultValue = "");

private:
    std::shared_ptr<smithos::storage::Database> db_;
    mutable std::mutex mutex_;
    bool initialized_ = false;
};

}
