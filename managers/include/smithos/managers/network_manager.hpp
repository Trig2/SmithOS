#pragma once

#include <string>
#include <vector>

#include "smithos/managers/manager_service.hpp"
#include "smithos/core/error.hpp"
#include "smithos/ipc/dbus.hpp"

namespace smithos::managers {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

class NetworkManager : public ManagerService {
public:
    NetworkManager();
    ~NetworkManager() override;

    NetworkManager(const NetworkManager&) = delete;
    NetworkManager& operator=(const NetworkManager&) = delete;

    Result<void> registerMethods() override;

protected:
    Result<void> registerSecurityOperations() override;

public:
    Result<void> unregisterMethods() override;

    Result<std::vector<std::string>> listInterfaces();
    Result<std::string> getInterfaceInfo(const std::string& interface);
    Result<void> setInterfaceUp(const std::string& interface);
    Result<void> setInterfaceDown(const std::string& interface);
    Result<void> setStaticIP(const std::string& interface, const std::string& ip, const std::string& netmask, const std::string& gateway);
    Result<void> setDHCP(const std::string& interface);
    Result<std::string> getDnsServers();
    Result<void> setDnsServers(const std::vector<std::string>& dnsServers);
    Result<std::string> getConnectionInfo(const std::string& interface);

private:
    class NetworkCapabilityImpl;
    std::unique_ptr<NetworkCapabilityImpl> impl_;
};

}
