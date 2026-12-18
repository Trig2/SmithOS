#include "smithos/managers/manager_service.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <vector>
#include <atomic>
#include <chrono>
#include <string>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;
using smithos::security::AuthorizationRequest;
using smithos::security::PermissionDecision;

static bool g_useSystemBus = true;
static bool g_dbusNameRegistrationEnabled = true;

static std::string permissionToolFor(const std::string& service, const std::string& method) {
    const auto starts = [&method](const std::string& prefix) {
        return method.rfind(prefix, 0) == 0;
    };
    std::string domain = service;
    if (domain == "hardware-monitor" || domain == "hardware_monitor") domain = "hardware";
    if (domain == "processes") domain = "process";
    if (domain == "applications") domain = "application";
    if (domain == "services") domain = "service";
    if (domain == "filesystem" || domain == "process" || domain == "application" ||
        domain == "service" || domain == "hardware" || domain == "network" || domain == "power") {
        if (domain == "filesystem") {
            if (starts("List")) return "filesystem.list";
            if (starts("Read")) return "filesystem.read";
            if (starts("Search")) return "filesystem.search";
            if (starts("Get")) return "filesystem.info";
            if (starts("Write")) return "filesystem.write";
            if (starts("Copy")) return "filesystem.copy";
            if (starts("Move")) return "filesystem.move";
            if (method == "CreateDirectory") return "filesystem.mkdir";
            if (starts("Delete")) return "filesystem.delete";
        } else if (domain == "process") {
            if (starts("List")) return "process.list";
            if (starts("Get")) return "process.info";
            if (method == "StartProcess") return "process.start";
            if (method == "TerminateProcess") return "process.terminate";
            if (method == "KillProcess") return "process.kill";
        } else if (domain == "application") {
            if (starts("List")) return "application.list";
            if (starts("Get")) return "application.info";
            if (method == "LaunchApplication") return "application.launch";
            if (method == "InstallPackage") return "application.install";
            if (method == "RemovePackage") return "application.remove";
        } else if (domain == "service") {
            if (starts("List")) return "service.list";
            if (method == "GetServiceLogs") return "service.logs";
            if (starts("Get")) return "service.info";
            if (method == "StartService") return "service.start";
            if (method == "StopService") return "service.stop";
            if (method == "RestartService") return "service.restart";
            if (method == "EnableService") return "service.enable";
            if (method == "DisableService") return "service.disable";
        } else if (domain == "hardware") {
            if (starts("Get")) return "hardware.info";
        } else if (domain == "network") {
            if (starts("Get") || starts("List")) return "network.info";
        } else if (domain == "power") {
            if (starts("Get") || method == "IsOnBattery") return "power.info";
        }
    }
    return {};
}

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
    auto permissionInit = permissionManager_.initialize(nullptr);
    if (!permissionInit.ok()) return permissionInit;
    return Result<void>(SmithError::Ok());
}

Result<void> ManagerService::start() {
    dbus_.setAuthorizationHandler([this](const smithos::ipc::DBusCallContext& context,
                                         const std::string&, const std::string& member) -> Result<void> {
        if (!context.hasUnixUser) {
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                "caller UID is unavailable; refusing D-Bus operation"));
        }

        const std::string policyName = permissionToolFor(id(), member);
        if (policyName.empty()) {
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                "no authorization policy is defined for " + id() + "." + member));
        }

        static std::atomic<uint64_t> requestCounter{0};
        AuthorizationRequest request;
        request.requestId = std::to_string(context.userId) + "-" +
            std::to_string(++requestCounter);
        request.toolName = policyName;
        request.userId = std::to_string(context.userId);
        request.operation = member;
        request.classification = permissionManager_.classifyOperation(policyName, member);
        request.timestamp = std::chrono::system_clock::now();

        auto decision = permissionManager_.authorize(request);
        if (!decision.ok()) {
            return Result<void>(decision.error());
        }
        if (decision.value().decision != PermissionDecision::Allow) {
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                "operation denied by policy " + policyName + ": " + decision.value().reason));
        }
        return Result<void>(SmithError::Ok());
    });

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
