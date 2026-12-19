#include "smithos/managers/service_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/security_runtime.hpp"

#include <vector>
#include <string>
#include <sstream>
#include <algorithm>
#include <unordered_set>
#include <fcntl.h>
#include <cerrno>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#include <charconv>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::ServiceInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

namespace {
static bool validUnitName(const std::string& name) {
    if (name.empty() || name.size() > 255 || name.front() == '-' ||
        name.find('/') != std::string::npos || name.find("..") != std::string::npos)
        return false;
    for (unsigned char ch : name) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
              ch == '.' || ch == '@' || ch == ':' || ch == '\\'))
            return false;
    }
    return true;
}

struct CommandResult {
    std::string output;
    int exitCode{-1};
    bool truncated{false};
};

static Result<CommandResult> runCommand(const std::vector<std::string>& arguments) {
    if (arguments.empty()) {
        return Result<CommandResult>(SmithError(ErrorCategory::InvalidArgument, 0,
            "command arguments cannot be empty"));
    }

    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) < 0)
        return Result<CommandResult>(SmithError::fromErrno(errno));

    // Build argv and resolve the fixed executable before fork. Only async-
    // signal-safe operations are performed in the child before exec.
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (const auto& argument : arguments)
        argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);
    const std::string executable = arguments.front() == "systemctl"
        ? "/usr/bin/systemctl" : "/usr/bin/journalctl";

    pid_t pid = fork();
    if (pid < 0) {
        const int savedErrno = errno;
        close(pipefd[0]);
        close(pipefd[1]);
        return Result<CommandResult>(SmithError::fromErrno(savedErrno));
    }

    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(126);
        close(pipefd[1]);
        execv(executable.c_str(), argv.data());
        _exit(errno == ENOENT ? 127 : 126);
    }

    close(pipefd[1]);
    CommandResult result;
    constexpr size_t maxCapturedOutput = 1024 * 1024;
    char buffer[4096];
    ssize_t count;
    while (true) {
        count = read(pipefd[0], buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        // Keep draining the pipe to avoid blocking the child, but bound memory
        // use even when journalctl or systemctl emits unexpectedly large data.
        const size_t available = maxCapturedOutput > result.output.size()
            ? maxCapturedOutput - result.output.size() : 0;
        const size_t captured = std::min(available, static_cast<size_t>(count));
        if (captured > 0) result.output.append(buffer, captured);
        if (captured < static_cast<size_t>(count)) result.truncated = true;
    }
    const int readErrno = count < 0 ? errno : 0;
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        return Result<CommandResult>(SmithError::fromErrno(errno));
    }
    if (readErrno != 0)
        return Result<CommandResult>(SmithError::fromErrno(readErrno));
    if (result.truncated)
        return Result<CommandResult>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
            "system command output exceeded the 1 MiB capture limit"));

    result.exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
    if (result.exitCode == 127)
        return Result<CommandResult>(SmithError(ErrorCategory::NotFound, ENOENT,
            "required system command was not found: " + arguments.front()));
    return Result<CommandResult>(std::move(result));
}

static bool parseLineCount(const std::string& raw, int& lines) {
    if (raw.empty()) return false;
    const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), lines, 10);
    return parsed.ec == std::errc{} && parsed.ptr == raw.data() + raw.size() &&
           lines >= 1 && lines <= 10000;
}

static std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}
} // namespace

class ServiceManager::ServiceCapabilityImpl {
public:
    Result<std::vector<ServiceInfo>> listServices(smithos::ipc::DbusConnection&) {
        auto command = runCommand({"systemctl", "list-units", "--type=service", "--all",
                                   "--no-legend", "--plain", "--no-pager"});
        if (!command.ok()) return Result<std::vector<ServiceInfo>>(command.error());
        if (command.value().exitCode != 0)
            return Result<std::vector<ServiceInfo>>(SmithError(ErrorCategory::Ipc,
                command.value().exitCode, "systemctl could not list services: " +
                trim(command.value().output)));
        if (command.value().truncated)
            return Result<std::vector<ServiceInfo>>(SmithError(ErrorCategory::InvalidArgument,
                EFBIG, "systemctl service list exceeded the 1 MiB output limit"));

        // Query unit-file states once rather than spawning systemctl once
        // per service. This keeps enumeration bounded in process creation cost.
        auto unitFiles = runCommand({"systemctl", "list-unit-files", "--type=service",
                                     "--no-legend", "--no-pager"});
        if (!unitFiles.ok()) return Result<std::vector<ServiceInfo>>(unitFiles.error());
        if (unitFiles.value().exitCode != 0)
            return Result<std::vector<ServiceInfo>>(SmithError(ErrorCategory::Ipc,
                unitFiles.value().exitCode, "systemctl could not list service unit files"));
        if (unitFiles.value().truncated)
            return Result<std::vector<ServiceInfo>>(SmithError(ErrorCategory::InvalidArgument,
                EFBIG, "systemctl unit-file list exceeded the 1 MiB output limit"));

        std::unordered_set<std::string> enabledUnits;
        std::istringstream unitInput(unitFiles.value().output);
        std::string unitLine;
        while (std::getline(unitInput, unitLine)) {
            std::istringstream row(unitLine);
            std::string unitName, state;
            if (row >> unitName >> state &&
                (state == "enabled" || state == "enabled-runtime")) {
                enabledUnits.insert(std::move(unitName));
            }
        }

        constexpr std::size_t maximumServices = 5000;
        std::vector<ServiceInfo> services;
        std::istringstream input(command.value().output);
        std::string line;
        while (std::getline(input, line)) {
            std::istringstream row(line);
            std::string name, load, active, subState;
            if (!(row >> name >> load >> active >> subState)) continue;
            if (name.size() < 8 || name.compare(name.size() - 8, 8, ".service") != 0)
                continue;
            std::string description;
            std::getline(row, description);
            ServiceInfo info;
            info.name = name;
            info.displayName = name;
            info.description = trim(description);
            info.state = active;
            info.subState = subState;
            info.enabled = enabledUnits.find(name) != enabledUnits.end();
            if (services.size() >= maximumServices) {
                return Result<std::vector<ServiceInfo>>(SmithError(
                    ErrorCategory::InvalidArgument, E2BIG,
                    "service enumeration exceeded the 5000-service limit"));
            }
            services.push_back(std::move(info));
        }
        return Result<std::vector<ServiceInfo>>(std::move(services));
    }

    Result<ServiceInfo> getServiceInfo(smithos::ipc::DbusConnection& conn,
                                       const std::string& name) {
        auto services = listServices(conn);
        if (!services.ok()) return Result<ServiceInfo>(services.error());
        for (const auto& service : services.value()) {
            if (service.name == name || service.name == name + ".service")
                return Result<ServiceInfo>(service);
        }
        return Result<ServiceInfo>(SmithError(ErrorCategory::NotFound, 0,
            "service not found: " + name));
    }

    Result<void> runUnitAction(const std::string& action, const std::string& name) {
        if (!validUnitName(name))
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid systemd unit name"));
        auto result = runCommand({"systemctl", action, name});
        if (!result.ok()) return Result<void>(result.error());
        if (result.value().exitCode != 0)
            return Result<void>(SmithError(ErrorCategory::Ipc, result.value().exitCode,
                "systemctl " + action + " failed: " + trim(result.value().output)));
        return Result<void>(SmithError::Ok());
    }

    Result<void> startService(smithos::ipc::DbusConnection&, const std::string& name) {
        return runUnitAction("start", name);
    }
    Result<void> stopService(smithos::ipc::DbusConnection&, const std::string& name) {
        return runUnitAction("stop", name);
    }
    Result<void> restartService(smithos::ipc::DbusConnection&, const std::string& name) {
        return runUnitAction("restart", name);
    }
    Result<void> enableService(smithos::ipc::DbusConnection&, const std::string& name) {
        return runUnitAction("enable", name);
    }
    Result<void> disableService(smithos::ipc::DbusConnection&, const std::string& name) {
        return runUnitAction("disable", name);
    }

    Result<std::string> getServiceLogs(smithos::ipc::DbusConnection&,
                                       const std::string& name, int lines) {
        if (!validUnitName(name))
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid systemd unit name"));
        if (lines < 1 || lines > 10000)
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
                "log line count must be between 1 and 10000"));
        auto result = runCommand({"journalctl", "-u", name,
                                  "--lines=" + std::to_string(lines), "--no-pager",
                                  "--output=short-iso"});
        if (!result.ok()) return Result<std::string>(result.error());
        if (result.value().exitCode != 0)
            return Result<std::string>(SmithError(ErrorCategory::Ipc, result.value().exitCode,
                "journalctl failed: " + trim(result.value().output)));
        if (result.value().truncated)
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                "journal output exceeded the 1 MiB response limit"));
        return Result<std::string>(std::move(result.value().output));
    }

    Result<std::string> getServiceStatus(smithos::ipc::DbusConnection&,
                                         const std::string& name) {
        if (!validUnitName(name))
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid systemd unit name"));
        auto result = runCommand({"systemctl", "show", "--property=ActiveState",
                                  "--value", name});
        if (!result.ok()) return Result<std::string>(result.error());
        if (result.value().exitCode != 0)
            return Result<std::string>(SmithError(ErrorCategory::NotFound,
                result.value().exitCode, "service not found: " + name));
        if (result.value().truncated)
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                "service status output exceeded the 1 MiB response limit"));
        return Result<std::string>("Service: " + name + ", State: " +
                                   trim(result.value().output));
    }
};

ServiceManager::ServiceManager()
    : ManagerService("services", "org.smithos.ServiceManager", "/org/smithos/ServiceManager"),
      impl_(std::make_unique<ServiceCapabilityImpl>()) {}

Result<void> ServiceManager::registerSecurityOperations() {
    if (!securityRuntime()) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "service manager has no shared security runtime"));
    }

    const auto registerAction = [this](
        const std::string& operation,
        std::function<Result<void>(const std::string&)> action) {
        return securityRuntime()->registerApprovedOperation(operation,
            [action = std::move(action)](
                const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
                if (args.size() != 1 || !std::holds_alternative<std::string>(args[0])) {
                    return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                        "service operation expects one systemd unit name"));
                }
                return action(std::get<std::string>(args[0]));
            });
    };

    auto registered = registerAction("service.start",
        [this](const std::string& name) { return executeApprovedMutation("service.start", [&] { return startService(name); }); });
    if (!registered.ok()) return registered;
    registered = registerAction("service.stop",
        [this](const std::string& name) { return executeApprovedMutation("service.stop", [&] { return stopService(name); }); });
    if (!registered.ok()) return registered;
    registered = registerAction("service.restart",
        [this](const std::string& name) { return executeApprovedMutation("service.restart", [&] { return restartService(name); }); });
    if (!registered.ok()) return registered;
    registered = registerAction("service.enable",
        [this](const std::string& name) { return executeApprovedMutation("service.enable", [&] { return enableService(name); }); });
    if (!registered.ok()) return registered;
    return registerAction("service.disable",
        [this](const std::string& name) { return executeApprovedMutation("service.disable", [&] { return disableService(name); }); });
}

Result<void> ServiceManager::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"ListServices", "", "as",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = listServices();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             std::vector<std::string> out;
             for (const auto& s : res.value()) out.push_back(s.name);
             return Result<std::vector<std::string>>(std::move(out));
         }},
        {"GetServiceInfo", "s", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "GetServiceInfo expects one unit name"));
             auto res = getServiceInfo(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value().name});
         }},
        {"StartService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "StartService expects one unit name"));
             auto res = startService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"StopService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "StopService expects one unit name"));
             auto res = stopService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"RestartService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "RestartService expects one unit name"));
             auto res = restartService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"EnableService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "EnableService expects one unit name"));
             auto res = enableService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"DisableService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "DisableService expects one unit name"));
             auto res = disableService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"GetServiceLogs", "si", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.empty() || args.size() > 2) {
                 return Result<std::vector<std::string>>(SmithError(
                     ErrorCategory::InvalidArgument, 0,
                     "GetServiceLogs expects a unit name and optional line count"));
             }
             int lines = 100;
             if (args.size() == 2 && !parseLineCount(args[1], lines)) {
                 return Result<std::vector<std::string>>(SmithError(
                     ErrorCategory::InvalidArgument, 0,
                     "log line count must be an integer between 1 and 10000"));
             }
             auto res = getServiceLogs(args[0], lines);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
        {"GetServiceStatus", "s", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "GetServiceStatus expects one unit name"));
             auto res = getServiceStatus(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
    };

    std::vector<DBusSignalInfo> signals = {
        {"ServiceStarted", "s"},
        {"ServiceStopped", "s"},
        {"ServiceFailed", "s"},
        {"ServiceRestarted", "s"},
    };

    return dbus().registerObject(dbusPath(), dbusInterface(), methods, signals);
}

Result<void> ServiceManager::unregisterMethods() {
    return dbus().unregisterObject(dbusPath());
}

Result<std::vector<ServiceInfo>> ServiceManager::listServices() {
    return impl_->listServices(dbus());
}

Result<ServiceInfo> ServiceManager::getServiceInfo(const std::string& name) {
    return impl_->getServiceInfo(dbus(), name);
}

Result<void> ServiceManager::startService(const std::string& name) {
    if (!isApprovedMutation("service.start")) return Result<void>(directMutationDenied("service.start"));
    return impl_->startService(dbus(), name);
}

Result<void> ServiceManager::stopService(const std::string& name) {
    if (!isApprovedMutation("service.stop")) return Result<void>(directMutationDenied("service.stop"));
    return impl_->stopService(dbus(), name);
}

Result<void> ServiceManager::restartService(const std::string& name) {
    if (!isApprovedMutation("service.restart")) return Result<void>(directMutationDenied("service.restart"));
    return impl_->restartService(dbus(), name);
}

Result<void> ServiceManager::enableService(const std::string& name) {
    if (!isApprovedMutation("service.enable")) return Result<void>(directMutationDenied("service.enable"));
    return impl_->enableService(dbus(), name);
}

Result<void> ServiceManager::disableService(const std::string& name) {
    if (!isApprovedMutation("service.disable")) return Result<void>(directMutationDenied("service.disable"));
    return impl_->disableService(dbus(), name);
}

Result<std::string> ServiceManager::getServiceLogs(const std::string& name, int lines) {
    return impl_->getServiceLogs(dbus(), name, lines);
}

Result<std::string> ServiceManager::getServiceStatus(const std::string& name) {
    return impl_->getServiceStatus(dbus(), name);
}

ServiceManager::~ServiceManager() = default;

}
