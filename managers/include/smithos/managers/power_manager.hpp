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

class PowerManager : public ManagerService {
public:
    PowerManager();
    ~PowerManager() override;

    PowerManager(const PowerManager&) = delete;
    PowerManager& operator=(const PowerManager&) = delete;

    Result<void> registerMethods() override;

protected:
    Result<void> registerSecurityOperations() override;

public:
    Result<void> unregisterMethods() override;

    Result<std::string> getBatteryInfo();
    Result<int> getBatteryPercent();
    Result<std::string> getBatteryState();
    Result<int> getTimeRemaining();
    Result<bool> isOnBattery();
    Result<void> suspend();
    Result<void> hibernate();
    Result<void> requestShutdown();
    Result<void> reboot();
    Result<void> setBrightness(int percent);
    Result<int> getBrightness();
    Result<std::vector<std::string>> getPowerProfiles();
    Result<void> setPowerProfile(const std::string& profile);

private:
    class PowerCapabilityImpl;
    std::unique_ptr<PowerCapabilityImpl> impl_;
};

}
