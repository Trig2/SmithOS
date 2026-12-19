#pragma once

#include <string>
#include <vector>

#include "smithos/managers/manager_service.hpp"
#include "smithos/system/capabilities.hpp"
#include "smithos/core/error.hpp"
#include "smithos/ipc/dbus.hpp"

namespace smithos::managers {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::ServiceInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

class ServiceManager : public ManagerService {
public:
    ServiceManager();
    ~ServiceManager() override;

    ServiceManager(const ServiceManager&) = delete;
    ServiceManager& operator=(const ServiceManager&) = delete;

    Result<void> registerMethods() override;

protected:
    Result<void> registerSecurityOperations() override;

public:
    Result<void> unregisterMethods() override;

    Result<std::vector<ServiceInfo>> listServices();
    Result<ServiceInfo> getServiceInfo(const std::string& name);
    Result<void> startService(const std::string& name);
    Result<void> stopService(const std::string& name);
    Result<void> restartService(const std::string& name);
    Result<void> enableService(const std::string& name);
    Result<void> disableService(const std::string& name);
    Result<std::string> getServiceLogs(const std::string& name, int lines = 100);
    Result<std::string> getServiceStatus(const std::string& name);

private:
    class ServiceCapabilityImpl;
    std::unique_ptr<ServiceCapabilityImpl> impl_;
};

}
