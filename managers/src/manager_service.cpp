#include "smithos/managers/manager_service.hpp"
#include "smithos/security/security_runtime.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <vector>
#include <atomic>
#include <chrono>
#include <string>
#include <cstdlib>
#include <filesystem>
#include <cctype>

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
            if (method == "LaunchApplication" || method == "RequestApplicationLaunch") return "application.launch";
            if (method == "GetApplicationExecution") return "application.info";
            if (method == "RequestApplicationTermination") return "application.terminate";
            if (method == "TerminateApplication") return "application.terminate.legacy";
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
            if (method == "SetInterfaceUp") return "network.interface.up";
            if (method == "SetInterfaceDown") return "network.interface.down";
            if (method == "SetStaticIP") return "network.static_ip";
            if (method == "SetDHCP") return "network.dhcp";
            if (method == "SetDnsServers") return "network.dns";
        } else if (domain == "power") {
            if (starts("Get") || method == "IsOnBattery") return "power.info";
            if (method == "Suspend") return "power.suspend";
            if (method == "Hibernate") return "power.hibernate";
            if (method == "Shutdown") return "power.shutdown";
            if (method == "Reboot") return "power.reboot";
            if (method == "SetBrightness") return "power.brightness";
            if (method == "SetPowerProfile") return "power.profile";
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
    if (securityRuntime_) {
        auto registered = registerSecurityOperations();
        if (!registered.ok()) return registered;
    }
    auto permissionInit = permissionManager_.initialize(nullptr);
    if (!permissionInit.ok()) return permissionInit;

    namespace fs = std::filesystem;
    const char* stateHome = std::getenv("XDG_STATE_HOME");
    const char* home = std::getenv("HOME");
    fs::path stateDirectory;
    if (stateHome && *stateHome) {
        stateDirectory = stateHome;
    } else if (home && *home) {
        stateDirectory = fs::path(home) / ".local" / "state";
    } else {
        return Result<void>(SmithError(ErrorCategory::Database, 0,
            "cannot determine a state directory for the security audit log"));
    }

    std::string safeServiceId = id();
    for (char& ch : safeServiceId) {
        const unsigned char value = static_cast<unsigned char>(ch);
        if (!std::isalnum(value) && ch != '-' && ch != '_') ch = '_';
    }

    const fs::path auditDirectory = stateDirectory / "smithos" / "audit";
    std::error_code fsError;
    fs::create_directories(auditDirectory, fsError);
    if (fsError) {
        return Result<void>(SmithError(ErrorCategory::Database, fsError.value(),
            "cannot create audit directory: " + fsError.message()));
    }
    fs::permissions(auditDirectory, fs::perms::owner_all,
                    fs::perm_options::replace, fsError);
    if (fsError) {
        return Result<void>(SmithError(ErrorCategory::Database, fsError.value(),
            "cannot secure audit directory permissions: " + fsError.message()));
    }

    const fs::path auditPath = auditDirectory / (safeServiceId + ".sqlite");
    auto auditInit = auditLogger_.initialize(auditPath.string());
    if (!auditInit.ok()) {
        return Result<void>(SmithError(ErrorCategory::Database, 0,
            "failed to initialize mandatory audit log: " + auditInit.error().message()));
    }
    fs::permissions(auditPath, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace, fsError);
    if (fsError) {
        auditLogger_.shutdown();
        return Result<void>(SmithError(ErrorCategory::Database, fsError.value(),
            "cannot secure audit database permissions: " + fsError.message()));
    }
    return Result<void>(SmithError::Ok());
}

Result<ManagerService::PolicyEvaluation> ManagerService::evaluatePolicy(
    const smithos::ipc::DBusCallContext& context,
    const std::string& member,
    const std::string& requestId) {
    if (requestId.empty() || context.sender.empty() || !context.hasUnixUser ||
        !context.hasUnixProcess || context.userId == 0 || context.processId <= 1 ||
        context.processStartTimeTicks == 0) {
        return Result<PolicyEvaluation>(SmithError(ErrorCategory::Permission, 0,
            "policy evaluation requires a daemon-verified caller incarnation"));
    }

    auto currentStartTime = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(context.processId), static_cast<uid_t>(context.userId));
    if (!currentStartTime.ok() ||
        currentStartTime.value() != context.processStartTimeTicks) {
        return Result<PolicyEvaluation>(SmithError(ErrorCategory::Permission, 0,
            "policy evaluation caller process incarnation is no longer current"));
    }

    const std::string policyName = permissionToolFor(id(), member);
    if (policyName.empty()) {
        return Result<PolicyEvaluation>(SmithError(ErrorCategory::Permission, 0,
            "no authorization policy is defined for " + id() + "." + member));
    }

    AuthorizationRequest request;
    request.requestId = requestId;
    request.toolName = policyName;
    request.userId = std::to_string(context.userId);
    request.operation = member;
    request.classification = permissionManager_.classifyOperation(policyName, member);
    request.timestamp = std::chrono::system_clock::now();

    auto authorization = permissionManager_.authorize(request);
    if (!authorization.ok()) return authorization.error();
    return PolicyEvaluation{policyName, authorization.value()};
}

Result<void> ManagerService::start() {
    dbus_.setAuthorizationHandler([this](const smithos::ipc::DBusCallContext& context,
                                         const std::string&, const std::string& member,
                                         const std::vector<smithos::ipc::DBusValue>& arguments) -> Result<void> {
        // Typed arguments are bound into approval requests without being
        // serialized into the authorization audit details.
        static std::atomic<uint64_t> requestCounter{0};
        const std::string userId = context.hasUnixUser
            ? std::to_string(context.userId) : "unknown";
        const std::string policyName = permissionToolFor(id(), member);
        const std::string auditTool = policyName.empty() ? id() : policyName;
        const auto auditDecision = [this, &userId, &auditTool, &member](
            const std::string& requestId, const std::string& reason, bool granted) -> Result<void> {
            auto logged = auditLogger_.logAuthorizationRequest(
                requestId, userId, auditTool, member, reason, granted);
            if (!logged.ok()) {
                return Result<void>(SmithError(ErrorCategory::Database, 0,
                    "audit log write failed; refusing D-Bus operation: " + logged.error().message()));
            }
            return Result<void>(SmithError::Ok());
        };

        const auto uniqueRequestId = [&]() {
            const auto now = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            return id() + "-" + std::to_string(now) + "-" +
                std::to_string(++requestCounter);
        };
        const std::string requestId = uniqueRequestId();

        if (!context.hasUnixUser || !context.hasUnixProcess || context.processId == 0) {
            const std::string reason =
                "denied: daemon-verified caller UID and PID are required";
            auto audited = auditDecision(requestId, reason, false);
            if (!audited.ok()) return audited;
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                "verified caller UID and PID are unavailable; refusing D-Bus operation"));
        }

        if (policyName.empty()) {
            const std::string reason = "denied: no authorization policy is defined for " +
                id() + "." + member;
            auto audited = auditDecision(requestId, reason, false);
            if (!audited.ok()) return audited;
            return Result<void>(SmithError(ErrorCategory::Permission, 0, reason));
        }

        auto evaluation = evaluatePolicy(context, member, requestId);
        if (!evaluation.ok()) {
            const std::string reason = "denied: authorization evaluation failed: " +
                evaluation.error().message();
            auto audited = auditDecision(requestId, reason, false);
            if (!audited.ok()) return audited;
            return Result<void>(evaluation.error());
        }
        const auto& decision = evaluation.value().authorization;
        const bool granted = decision.decision == PermissionDecision::Allow;

        if (decision.decision == PermissionDecision::RequireConfirmation ||
            decision.decision == PermissionDecision::RequireElevation) {
            // The execution coordinator owns the application-launch approval
            // record so denial/expiry can reconcile its lifecycle state. Let
            // this one context-authenticated request reach its handler; that
            // handler creates the registered application.launch approval.
            if (member == "RequestApplicationLaunch") {
                return auditDecision(requestId,
                    "approval creation delegated to application execution coordinator",
                    true);
            }
            if (!securityRuntime_ || context.sender.empty() ||
                !context.hasUnixProcess || context.processId == 0) {
                const std::string reason =
                    "denied: approval workflow is unavailable for this operation";
                auto audited = auditDecision(requestId, reason, false);
                if (!audited.ok()) return audited;
                return Result<void>(SmithError(ErrorCategory::Permission, 0, reason));
            }

            // Keep the UID marker last: ApprovalManager uses that authenticated
            // component to prevent the same Unix user approving their own request.
            // The PID and unique bus name additionally bind execution to the
            // original daemon-verified process rather than a replacement caller.
            auto requesterPrincipal = context.verifiedPrincipal();
            if (!requesterPrincipal.ok()) {
                const std::string reason =
                    "denied: daemon-verified requester identity is incomplete";
                auto audited = auditDecision(requestId, reason, false);
                if (!audited.ok()) return audited;
                return Result<void>(SmithError(ErrorCategory::Permission, 0, reason));
            }
            auto approval = securityRuntime_->requestApproval(
                context, policyName, arguments);
            if (!approval.ok()) {
                const std::string reason = "denied: approval request could not be created: " +
                    approval.error().message();
                auto audited = auditDecision(requestId, reason, false);
                if (!audited.ok()) return audited;
                return Result<void>(SmithError(ErrorCategory::Permission, 0, reason));
            }

            const std::string reason =
                "approval requested; request_id=" + approval.value();
            auto audited = auditDecision(approval.value(), reason, false);
            if (!audited.ok()) return audited;
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                reason + "; review it through org.smithos.Approval"));
        }

        const std::string reason = (granted ? "granted: " : "denied: ") +
            decision.reason;
        auto audited = auditDecision(requestId, reason, granted);
        if (!audited.ok()) return audited;

        if (!granted) {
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
    // Backend::shutdown() runs stop() before shutdown(). Derived shutdown()
    // methods may also call stop(), so make the operation safely idempotent.
    // In particular, do not try to unregister D-Bus objects after the
    // connection has already been closed by an earlier stop().
    if (!dbus_.isConnected()) {
        setState(ServiceState::Stopped);
        return Result<void>(SmithError::Ok());
    }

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
    auto stopped = stop();
    auditLogger_.shutdown();
    return stopped;
}

bool ManagerService::isHealthy() const {
    return dbus_.isConnected() && state() == ServiceState::Running;
}

}
