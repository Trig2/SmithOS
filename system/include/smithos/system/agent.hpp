#pragma once

#include <string>
#include <memory>

#include "smithos/system/capabilities.hpp"
#include "smithos/core/error.hpp"

namespace smithos::system {

using smithos::core::Result;
using smithos::core::SmithError;

class SystemAgent {
public:
    SystemAgent() = default;
    virtual ~SystemAgent() = default;

    SystemAgent(const SystemAgent&) = delete;
    SystemAgent& operator=(const SystemAgent&) = delete;

    virtual Result<void> initialize() = 0;
    virtual Result<void> shutdown() = 0;

    virtual IFileSystemCapability* filesystem() = 0;
    virtual IProcessCapability* processes() = 0;
    virtual IApplicationCapability* applications() = 0;
    virtual IServiceCapability* services() = 0;
    virtual IHardwareCapability* hardware() = 0;

    virtual bool isHealthy() const = 0;
};

class SystemAgentFactory {
public:
    static Result<std::unique_ptr<SystemAgent>> create();
};

}
