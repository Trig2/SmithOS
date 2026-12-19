#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>
#include <utility>

#include "smithos/managers/manager_service.hpp"
#include "smithos/system/capabilities.hpp"
#include "smithos/core/error.hpp"
#include "smithos/ipc/dbus.hpp"

namespace smithos::managers {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::ApplicationInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

class ApplicationManager : public ManagerService {
public:
    using ExecutionLaunchHandler = std::function<Result<std::uint64_t>(
        const std::string&, const std::string&,
        const smithos::ipc::DBusCallContext&)>;
    using ExecutionTerminateHandler = std::function<Result<void>(
        std::uint64_t, const smithos::ipc::DBusCallContext&)>;
    using ExecutionQueryHandler = std::function<Result<std::vector<smithos::ipc::DBusValue>>(
        std::uint64_t, const smithos::ipc::DBusCallContext&)>;

    ApplicationManager();
    ~ApplicationManager() override;

    ApplicationManager(const ApplicationManager&) = delete;
    ApplicationManager& operator=(const ApplicationManager&) = delete;

    Result<void> registerMethods() override;

protected:
    Result<void> registerSecurityOperations() override;

public:
    Result<void> unregisterMethods() override;
    void setExecutionLaunchHandler(ExecutionLaunchHandler handler) {
        executionLaunchHandler_ = std::move(handler);
    }
    void setExecutionTerminateHandler(ExecutionTerminateHandler handler) {
        executionTerminateHandler_ = std::move(handler);
    }
    void setExecutionQueryHandler(ExecutionQueryHandler handler) {
        executionQueryHandler_ = std::move(handler);
    }

    Result<std::vector<ApplicationInfo>> listApplications();
    Result<ApplicationInfo> getApplicationInfo(const std::string& id);
    Result<int> launchApplication(const std::string& id);
    Result<void> terminateApplication(int pid);
    Result<void> installPackage(const std::string& packageName);
    Result<void> removePackage(const std::string& packageName);
    Result<std::vector<std::string>> getInstalledPackages();

private:
    class ApplicationCapabilityImpl;
    std::unique_ptr<ApplicationCapabilityImpl> impl_;
    ExecutionLaunchHandler executionLaunchHandler_;
    ExecutionTerminateHandler executionTerminateHandler_;
    ExecutionQueryHandler executionQueryHandler_;
};

}
