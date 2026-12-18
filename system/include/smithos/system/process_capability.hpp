#pragma once

#include "smithos/system/capabilities.hpp"

namespace smithos::system {

class ProcessCapability : public IProcessCapability {
public:
    Result<std::vector<ProcessInfo>> listProcesses() override;
    Result<ProcessInfo> getProcessInfo(int pid) override;
    Result<int> startProcess(const std::string& command, const std::vector<std::string>& args) override;
    Result<void> terminateProcess(int pid, int signal) override;
    Result<void> killProcess(int pid) override;
};

}
