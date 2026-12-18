#include "smithos/managers/service_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"

#include <vector>
#include <string>
#include <sstream>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::ServiceInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

class ServiceManager::ServiceCapabilityImpl {
public:
    static Result<std::string> callSystemdMethod(smithos::ipc::DbusConnection& conn,
                                                  const std::string& method,
                                                  const std::vector<std::string>& args = {}) {
        std::vector<std::string> reply;
        auto res = conn.callMethod("org.freedesktop.systemd1",
                                   "/org/freedesktop/systemd1",
                                   "org.freedesktop.systemd1.Manager",
                                   method, args, reply);
        if (!res.ok()) return Result<std::string>(res.error());
        return Result<std::string>(reply.empty() ? "" : reply[0]);
    }

    static Result<std::vector<std::string>> callSystemdMethodMulti(smithos::ipc::DbusConnection& conn,
                                                                    const std::string& method,
                                                                    const std::vector<std::string>& args = {}) {
        std::vector<std::string> reply;
        auto res = conn.callMethod("org.freedesktop.systemd1",
                                   "/org/freedesktop/systemd1",
                                   "org.freedesktop.systemd1.Manager",
                                   method, args, reply);
        if (!res.ok()) return Result<std::vector<std::string>>(res.error());
        return Result<std::vector<std::string>>(std::move(reply));
    }

    Result<std::vector<ServiceInfo>> listServices(smithos::ipc::DbusConnection& conn) {
        auto reply = callSystemdMethodMulti(conn, "ListUnits");
        if (!reply.ok()) return Result<std::vector<ServiceInfo>>(reply.error());

        std::vector<ServiceInfo> result;
        for (const auto& line : reply.value()) {
            if (line.empty()) continue;
            std::vector<std::string> parts;
            std::stringstream ss(line);
            std::string part;
            while (std::getline(ss, part, ' ')) {
                if (!part.empty()) parts.push_back(part);
            }
            if (parts.size() >= 4 && parts[0].find(".service") != std::string::npos) {
                ServiceInfo info;
                info.name = parts[0];
                info.displayName = parts[0];
                info.description = parts[1];
                info.state = parts[2];
                info.subState = parts[3];
                info.enabled = false;
                result.push_back(std::move(info));
            }
        }

        for (auto& info : result) {
            auto enabledRes = callSystemdMethod(conn, "GetUnitFileState", {info.name});
            if (enabledRes.ok() && enabledRes.value() == "enabled") {
                info.enabled = true;
            }
        }

        return Result<std::vector<ServiceInfo>>(std::move(result));
    }

    Result<ServiceInfo> getServiceInfo(smithos::ipc::DbusConnection& conn, const std::string& name) {
        auto services = listServices(conn);
        if (!services.ok()) return Result<ServiceInfo>(services.error());

        for (const auto& svc : services.value()) {
            if (svc.name == name || svc.name == name + ".service") {
                return Result<ServiceInfo>(svc);
            }
        }
        return Result<ServiceInfo>(SmithError(ErrorCategory::NotFound, 0,
            "service not found: " + name));
    }

    Result<void> startService(smithos::ipc::DbusConnection& conn, const std::string& name) {
        std::vector<std::string> reply;
        return conn.callMethod("org.freedesktop.systemd1",
                               "/org/freedesktop/systemd1",
                               "org.freedesktop.systemd1.Manager",
                               "StartUnit", {name, "replace"}, reply);
    }

    Result<void> stopService(smithos::ipc::DbusConnection& conn, const std::string& name) {
        std::vector<std::string> reply;
        return conn.callMethod("org.freedesktop.systemd1",
                               "/org/freedesktop/systemd1",
                               "org.freedesktop.systemd1.Manager",
                               "StopUnit", {name, "replace"}, reply);
    }

    Result<void> restartService(smithos::ipc::DbusConnection& conn, const std::string& name) {
        std::vector<std::string> reply;
        return conn.callMethod("org.freedesktop.systemd1",
                               "/org/freedesktop/systemd1",
                               "org.freedesktop.systemd1.Manager",
                               "RestartUnit", {name, "replace"}, reply);
    }

    Result<void> enableService(smithos::ipc::DbusConnection& conn, const std::string& name) {
        std::vector<std::string> reply;
        return conn.callMethod("org.freedesktop.systemd1",
                               "/org/freedesktop/systemd1",
                               "org.freedesktop.systemd1.Manager",
                               "EnableUnitFiles", {"[" + name + "]", "true", "true"}, reply);
    }

    Result<void> disableService(smithos::ipc::DbusConnection& conn, const std::string& name) {
        std::vector<std::string> reply;
        return conn.callMethod("org.freedesktop.systemd1",
                               "/org/freedesktop/systemd1",
                               "org.freedesktop.systemd1.Manager",
                               "DisableUnitFiles", {"[" + name + "]", "true"}, reply);
    }

    Result<std::string> getServiceLogs(smithos::ipc::DbusConnection& conn, const std::string& name, int lines) {
        pid_t pid = fork();
        if (pid < 0) {
            return Result<std::string>(SmithError::fromErrno(errno));
        }
        if (pid == 0) {
            std::string linesArg = "--lines=" + std::to_string(lines);
            execl("/usr/bin/journalctl", "journalctl", "-u", name.c_str(), linesArg.c_str(), "--no-pager", (char*)nullptr);
            _exit(127);
        }

        int pipefd[2];
        if (pipe(pipefd) < 0) {
            kill(pid, SIGKILL);
            return Result<std::string>(SmithError::fromErrno(errno));
        }

        pid_t pid2 = fork();
        if (pid2 < 0) {
            close(pipefd[0]); close(pipefd[1]);
            kill(pid, SIGKILL);
            return Result<std::string>(SmithError::fromErrno(errno));
        }
        if (pid2 == 0) {
            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[1]);
            execl("/usr/bin/journalctl", "journalctl", "-u", name.c_str(),
                  ("--lines=" + std::to_string(lines)).c_str(), "--no-pager", (char*)nullptr);
            _exit(127);
        }

        close(pipefd[1]);
        std::string output;
        char buffer[4096];
        ssize_t n;
        while ((n = read(pipefd[0], buffer, sizeof(buffer))) > 0) {
            output.append(buffer, n);
        }
        close(pipefd[0]);

        int status;
        waitpid(pid2, &status, 0);
        waitpid(pid, &status, 0);

        return Result<std::string>(std::move(output));
    }

    Result<std::string> getServiceStatus(smithos::ipc::DbusConnection& conn, const std::string& name) {
        auto reply = callSystemdMethod(conn, "GetUnitFileState", {name});
        if (!reply.ok()) return reply;
        return Result<std::string>("Service: " + name + ", State: " + reply.value());
    }
};

ServiceManager::ServiceManager()
    : ManagerService("services", "org.smithos.ServiceManager", "/org/smithos/ServiceManager"),
      impl_(std::make_unique<ServiceCapabilityImpl>()) {}

Result<void> ServiceManager::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"ListServices", "", "as",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             auto res = listServices();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             std::vector<std::string> out;
             for (const auto& s : res.value()) out.push_back(s.name);
             return Result<std::vector<std::string>>(std::move(out));
         }},
        {"GetServiceInfo", "s", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             auto res = getServiceInfo(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value().name});
         }},
        {"StartService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             auto res = startService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"StopService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             auto res = stopService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"RestartService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             auto res = restartService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"EnableService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             auto res = enableService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"DisableService", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             auto res = disableService(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"GetServiceLogs", "si", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             int lines = args.size() > 1 ? std::stoi(args[1]) : 100;
             auto res = getServiceLogs(args[0], lines);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
        {"GetServiceStatus", "s", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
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
    return impl_->startService(dbus(), name);
}

Result<void> ServiceManager::stopService(const std::string& name) {
    return impl_->stopService(dbus(), name);
}

Result<void> ServiceManager::restartService(const std::string& name) {
    return impl_->restartService(dbus(), name);
}

Result<void> ServiceManager::enableService(const std::string& name) {
    return impl_->enableService(dbus(), name);
}

Result<void> ServiceManager::disableService(const std::string& name) {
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
