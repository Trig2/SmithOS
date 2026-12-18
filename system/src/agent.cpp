#include "smithos/system/agent.hpp"
#include "smithos/system/filesystem_capability.hpp"
#include "smithos/system/process_capability.hpp"
#include "smithos/system/application_capability.hpp"
#include "smithos/system/service_capability.hpp"
#include "smithos/system/hardware_capability.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <memory>

namespace smithos::system {

using smithos::core::Result;
using smithos::core::SmithError;

class SystemAgentImpl : public SystemAgent {
public:
    Result<void> initialize() override {
        filesystem_ = std::make_unique<FileSystemCapability>();
        processes_ = std::make_unique<ProcessCapability>();
        applications_ = std::make_unique<ApplicationCapability>();
        services_ = std::make_unique<ServiceCapability>();
        hardware_ = std::make_unique<HardwareCapability>();
        SMITHOS_INFO("system", "SystemAgent initialized");
        return Result<void>(SmithError::Ok());
    }

    Result<void> shutdown() override {
        filesystem_.reset();
        processes_.reset();
        applications_.reset();
        services_.reset();
        hardware_.reset();
        SMITHOS_INFO("system", "SystemAgent shutdown");
        return Result<void>(SmithError::Ok());
    }

    IFileSystemCapability* filesystem() override { return filesystem_.get(); }
    IProcessCapability* processes() override { return processes_.get(); }
    IApplicationCapability* applications() override { return applications_.get(); }
    IServiceCapability* services() override { return services_.get(); }
    IHardwareCapability* hardware() override { return hardware_.get(); }

    bool isHealthy() const override {
        return filesystem_ && processes_ && applications_ && services_ && hardware_;
    }

private:
    std::unique_ptr<FileSystemCapability> filesystem_;
    std::unique_ptr<ProcessCapability> processes_;
    std::unique_ptr<ApplicationCapability> applications_;
    std::unique_ptr<ServiceCapability> services_;
    std::unique_ptr<HardwareCapability> hardware_;
};

Result<std::unique_ptr<SystemAgent>> SystemAgentFactory::create() {
    auto agent = std::make_unique<SystemAgentImpl>();
    auto res = agent->initialize();
    if (!res.ok()) {
        return Result<std::unique_ptr<SystemAgent>>(res.error());
    }
    return Result<std::unique_ptr<SystemAgent>>(std::move(agent));
}

}
