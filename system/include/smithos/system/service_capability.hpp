#pragma once

#include "smithos/system/capabilities.hpp"

namespace smithos::system {

class ServiceCapability : public IServiceCapability {
public:
    Result<std::vector<ServiceInfo>> listServices() override;
    Result<ServiceInfo> getServiceInfo(const std::string& name) override;
    Result<void> startService(const std::string& name) override;
    Result<void> stopService(const std::string& name) override;
    Result<void> restartService(const std::string& name) override;
    Result<void> enableService(const std::string& name) override;
    Result<void> disableService(const std::string& name) override;
    Result<std::string> getServiceLogs(const std::string& name, int lines) override;
};

}
