#include "smithos/core/config.hpp"

#include <cerrno>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <system_error>
#include <vector>

namespace smithos::core {

const nlohmann::json* Config::findValue(const std::string& key) const {
    if (key.empty() || key.front() == '.' || key.back() == '.' || !data_.is_object()) {
        return nullptr;
    }

    const nlohmann::json* current = &data_;
    std::stringstream path(key);
    std::string segment;
    while (std::getline(path, segment, '.')) {
        if (segment.empty() || !current->is_object()) {
            return nullptr;
        }
        auto it = current->find(segment);
        if (it == current->end()) {
            return nullptr;
        }
        current = &(*it);
    }
    return current;
}

Result<void> Config::load(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        return Result<void>(SmithError::fromErrno(errno));
    }

    try {
        nlohmann::json loaded;
        file >> loaded;
        if (!file.eof() && file.fail()) {
            return Result<void>(SmithError(ErrorCategory::Io, 0,
                "failed while reading config '" + path + "'"));
        }
        if (!loaded.is_object()) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "configuration root must be a JSON object: " + path));
        }

        data_ = std::move(loaded);
        path_ = path;
        return Result<void>(SmithError::Ok());
    } catch (const nlohmann::json::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "failed to parse config '" + path + "': " + ex.what()));
    }
}

Result<void> Config::save(const std::string& path) {
    if (!data_.is_object()) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "configuration root must be a JSON object"));
    }

    std::ofstream file(path, std::ios::out | std::ios::trunc);
    if (!file.is_open()) {
        return Result<void>(SmithError::fromErrno(errno));
    }

    file << std::setw(2) << data_ << "\n";
    file.flush();
    if (!file.good()) {
        return Result<void>(SmithError(ErrorCategory::Io, 0,
            "failed to write config '" + path + "'"));
    }
    file.close();
    if (file.fail()) {
        return Result<void>(SmithError(ErrorCategory::Io, 0,
            "failed to close config '" + path + "'"));
    }

    path_ = path;
    return Result<void>(SmithError::Ok());
}

Result<void> Config::set(const std::string& key, const nlohmann::json& value) {
    if (key.empty() || key.front() == '.' || key.back() == '.' || !data_.is_object()) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "configuration key must be a non-empty dotted path"));
    }

    std::vector<std::string> segments;
    std::stringstream path(key);
    std::string segment;
    while (std::getline(path, segment, '.')) {
        if (segment.empty()) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "configuration key contains an empty path segment: " + key));
        }
        segments.push_back(segment);
    }
    if (segments.empty()) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "configuration key must not be empty"));
    }

    nlohmann::json* current = &data_;
    for (std::size_t i = 0; i + 1 < segments.size(); ++i) {
        auto it = current->find(segments[i]);
        if (it == current->end()) {
            (*current)[segments[i]] = nlohmann::json::object();
            it = current->find(segments[i]);
        } else if (!it->is_object()) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "configuration path conflicts with a non-object value: " + segments[i]));
        }
        current = &(*it);
    }

    (*current)[segments.back()] = value;
    return Result<void>(SmithError::Ok());
}

}
