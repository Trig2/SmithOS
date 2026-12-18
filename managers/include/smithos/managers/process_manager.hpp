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
using smithos::system::ProcessInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

class ProcessManager : public ManagerService {
public:
    ProcessManager();
    ~ProcessManager() override;

    ProcessManager(const ProcessManager&) = delete;
    ProcessManager& operator=(const ProcessManager&) = delete;

    Result<void> registerMethods() override;

protected:
    Result<void> registerSecurityOperations() override;

public:
    Result<void> unregisterMethods() override;

    Result<std::vector<ProcessInfo>> listProcesses();
    Result<ProcessInfo> getProcessInfo(int pid);
    Result<int> startProcess(const std::string& command, const std::vector<std::string>& args);
    Result<void> terminateProcess(int pid, int signal = 15);
    Result<void> killProcess(int pid);
    Result<std::vector<ProcessInfo>> getProcessesByUser(const std::string& user);
    Result<std::vector<ProcessInfo>> getProcessesByName(const std::string& name);

private:
    class ProcessCapabilityImpl;
    std::unique_ptr<ProcessCapabilityImpl> impl_;
};

}
