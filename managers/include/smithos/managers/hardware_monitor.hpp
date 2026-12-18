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
using smithos::system::HardwareInfo;
using smithos::system::NetworkInfo;
using smithos::system::PowerInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

class HardwareMonitor : public ManagerService {
public:
    HardwareMonitor();
    ~HardwareMonitor() override;

    HardwareMonitor(const HardwareMonitor&) = delete;
    HardwareMonitor& operator=(const HardwareMonitor&) = delete;

    Result<void> registerMethods() override;
    Result<void> unregisterMethods() override;

    Result<HardwareInfo> getHardwareInfo();
    Result<std::vector<NetworkInfo>> getNetworkInfo();
    Result<PowerInfo> getPowerInfo();
    Result<std::string> getSystemUptime();
    Result<std::vector<std::string>> getTemperatureSensors();
    Result<std::string> getCpuInfo();
    Result<std::string> getMemoryInfo();
    Result<std::string> getDiskInfo();

private:
    class HardwareCapabilityImpl;
    std::unique_ptr<HardwareCapabilityImpl> impl_;
};

}
