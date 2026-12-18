#pragma once

#include <string>
#include <memory>
#include <functional>

#include "smithos/core/error.hpp"

namespace smithos::security {

using smithos::core::Result;
using smithos::core::SmithError;

class PolkitAuthority {
public:
    PolkitAuthority();
    ~PolkitAuthority();

    PolkitAuthority(const PolkitAuthority&) = delete;
    PolkitAuthority& operator=(const PolkitAuthority&) = delete;

    Result<void> initialize();
    void shutdown();

    Result<bool> checkAuthorization(const std::string& actionId,
                                     const std::string& subjectType = "unix-user",
                                     const std::string& subjectId = "",
                                     bool allowUserInteraction = true);

    Result<std::string> obtainAuthorization(const std::string& actionId,
                                             const std::string& subjectType = "unix-user",
                                             const std::string& subjectId = "",
                                             const std::string& message = "",
                                             const std::string& details = "");

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}
