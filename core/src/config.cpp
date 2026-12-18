#include "smithos/core/config.hpp"

#include <fstream>
#include <iomanip>
#include <system_error>

namespace smithos::core {

Result<void> Config::load(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        return Result<void>(SmithError::fromErrno(errno));
    }

    try {
        file >> data_;
        path_ = path;
        return Result<void>(SmithError::Ok());
    } catch (const nlohmann::json::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "failed to parse config '" + path + "': " + ex.what()));
    }
}

Result<void> Config::save(const std::string& path) {
    std::ofstream file(path);
    if (!file.is_open()) {
        return Result<void>(SmithError::fromErrno(errno));
    }

    file << std::setw(2) << data_ << "\n";
    if (!file.good()) {
        return Result<void>(SmithError(ErrorCategory::Io, 0,
            "failed to write config '" + path + "'"));
    }
    path_ = path;
    return Result<void>(SmithError::Ok());
}

Result<void> Config::set(const std::string& key, const nlohmann::json& value) {
    data_[key] = value;
    return Result<void>(SmithError::Ok());
}

}
