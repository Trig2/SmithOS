#include "smithos/managers/manager_service.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <vector>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

static bool g_useSystemBus = true;
static bool g_dbusNameRegistrationEnabled = true;

ManagerService::ManagerService(const std::string& id, const std::string& dbusInterface,
                               const std::string& dbusPath)
    : Service(id), dbusInterface_(dbusInterface), dbusPath_(dbusPath) {}

void ManagerService::setUseSystemBus(bool useSystemBus) {
    g_useSystemBus = useSystemBus;
}

void ManagerService::setDbusNameRegistrationEnabled(bool enabled) {
    g_dbusNameRegistrationEnabled = enabled;
}

Result<void> ManagerService::initialize() {
    SMITHOS_INFO("managers", "Initializing manager service: " + id());
    return Result<void>(SmithError::Ok());
}

Result<void> ManagerService::start() {
    auto     res = dbus_.connect(g_useSystemBus);
    if (!res.ok()) {
        std::string busType = g_useSystemBus ? "system" : "session";
        SMITHOS_ERROR("managers", "Failed to connect to " + busType + " bus for " + id() + ": " + res.error().message());
        return res;
    }

    if (g_dbusNameRegistrationEnabled) {
        res = dbus_.requestName("org.smithos." + id());
        if (!res.ok()) {
            SMITHOS_ERROR("managers", "Failed to request DBus name for " + id() + ": " + res.error().message());
            return res;
        }
    }

    res = registerMethods();
    if (!res.ok()) {
        SMITHOS_ERROR("managers", "Failed to register methods for " + id() + ": " + res.error().message());
        return res;
    }

    setState(ServiceState::Running);
    SMITHOS_INFO("managers", "Manager service started: " + id());
    return Result<void>(SmithError::Ok());
}

Result<void> ManagerService::stop() {
    auto res = unregisterMethods();
    if (!res.ok()) {
        SMITHOS_WARN("managers", "Failed to unregister methods for " + id() + ": " + res.error().message());
    }

    dbus_.disconnect();
    setState(ServiceState::Stopped);
    SMITHOS_INFO("managers", "Manager service stopped: " + id());
    return Result<void>(SmithError::Ok());
}

Result<void> ManagerService::shutdown() {
    return stop();
}

bool ManagerService::isHealthy() const {
    return dbus_.isConnected() && state() == ServiceState::Running;
}

}
