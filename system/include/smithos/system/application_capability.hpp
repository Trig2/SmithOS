#pragma once

#include "smithos/system/capabilities.hpp"

namespace smithos::system {

class ApplicationCapability : public IApplicationCapability {
public:
    Result<std::vector<ApplicationInfo>> listApplications() override;
    Result<ApplicationInfo> getApplicationInfo(const std::string& id) override;
    Result<int> launchApplication(const std::string& id) override;
    Result<void> terminateApplication(int pid) override;
    Result<void> installPackage(const std::string& packageName) override;
    Result<void> removePackage(const std::string& packageName) override;
};

}
