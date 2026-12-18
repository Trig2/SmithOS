#pragma once

#include "smithos/system/capabilities.hpp"

namespace smithos::system {

class HardwareCapability : public IHardwareCapability {
public:
    Result<HardwareInfo> getHardwareInfo() override;
    Result<std::vector<NetworkInfo>> getNetworkInfo() override;
    Result<PowerInfo> getPowerInfo() override;
    Result<std::string> getSystemUptime() override;
};

}
