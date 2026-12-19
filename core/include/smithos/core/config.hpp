#pragma once

#include <string>
#include <optional>

#include <nlohmann/json.hpp>

#include "smithos/core/error.hpp"

namespace smithos::core {

class Config {
public:
    Config() = default;

    Result<void> load(const std::string& path);
    Result<void> save(const std::string& path);

    const nlohmann::json& data() const { return data_; }
    bool empty() const { return data_.is_null() || data_.empty(); }

    template <typename T>
    Result<T> get(const std::string& key) const {
        const auto* value = findValue(key);
        if (!value) {
            return Result<T>(SmithError(ErrorCategory::NotFound, 0,
                "configuration key not found: " + key));
        }
        try {
            return Result<T>(value->get<T>());
        } catch (const nlohmann::json::exception& ex) {
            return Result<T>(SmithError(ErrorCategory::InvalidArgument, 0,
                "configuration key '" + key + "' type mismatch: " + ex.what()));
        }
    }

    Result<void> set(const std::string& key, const nlohmann::json& value);

    bool has(const std::string& key) const {
        return findValue(key) != nullptr;
    }

private:
    const nlohmann::json* findValue(const std::string& key) const;

    nlohmann::json data_ = nlohmann::json::object();
    std::string path_;
};

}
