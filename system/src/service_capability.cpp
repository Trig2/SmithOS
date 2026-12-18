#include "smithos/system/service_capability.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"

#include <vector>
#include <string>
#include <sstream>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace smithos::system {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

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

Result<std::vector<ServiceInfo>> ServiceCapability::listServices() {
    smithos::ipc::DbusConnection conn;
    auto res = conn.connect(true);
    if (!res.ok()) return Result<std::vector<ServiceInfo>>(res.error());

    res = conn.requestName("org.smithos.systemagent");
    if (!res.ok()) return Result<std::vector<ServiceInfo>>(res.error());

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

Result<ServiceInfo> ServiceCapability::getServiceInfo(const std::string& name) {
    auto services = listServices();
    if (!services.ok()) return Result<ServiceInfo>(services.error());

    for (const auto& svc : services.value()) {
        if (svc.name == name || svc.name == name + ".service") {
            return Result<ServiceInfo>(svc);
        }
    }
    return Result<ServiceInfo>(SmithError(ErrorCategory::NotFound, 0,
        "service not found: " + name));
}

Result<void> ServiceCapability::startService(const std::string& name) {
    smithos::ipc::DbusConnection conn;
    auto res = conn.connect(true);
    if (!res.ok()) return res;

    res = conn.requestName("org.smithos.systemagent");
    if (!res.ok()) return res;

    std::vector<std::string> reply;
    res = conn.callMethod("org.freedesktop.systemd1",
                          "/org/freedesktop/systemd1",
                          "org.freedesktop.systemd1.Manager",
                          "StartUnit", {name, "replace"}, reply);
    return res;
}

Result<void> ServiceCapability::stopService(const std::string& name) {
    smithos::ipc::DbusConnection conn;
    auto res = conn.connect(true);
    if (!res.ok()) return res;

    res = conn.requestName("org.smithos.systemagent");
    if (!res.ok()) return res;

    std::vector<std::string> reply;
    res = conn.callMethod("org.freedesktop.systemd1",
                          "/org/freedesktop/systemd1",
                          "org.freedesktop.systemd1.Manager",
                          "StopUnit", {name, "replace"}, reply);
    return res;
}

Result<void> ServiceCapability::restartService(const std::string& name) {
    smithos::ipc::DbusConnection conn;
    auto res = conn.connect(true);
    if (!res.ok()) return res;

    res = conn.requestName("org.smithos.systemagent");
    if (!res.ok()) return res;

    std::vector<std::string> reply;
    res = conn.callMethod("org.freedesktop.systemd1",
                          "/org/freedesktop/systemd1",
                          "org.freedesktop.systemd1.Manager",
                          "RestartUnit", {name, "replace"}, reply);
    return res;
}

Result<void> ServiceCapability::enableService(const std::string& name) {
    smithos::ipc::DbusConnection conn;
    auto res = conn.connect(true);
    if (!res.ok()) return res;

    res = conn.requestName("org.smithos.systemagent");
    if (!res.ok()) return res;

    std::vector<std::string> reply;
    res = conn.callMethod("org.freedesktop.systemd1",
                          "/org/freedesktop/systemd1",
                          "org.freedesktop.systemd1.Manager",
                          "EnableUnitFiles", {"[" + name + "]", "true", "true"}, reply);
    return res;
}

Result<void> ServiceCapability::disableService(const std::string& name) {
    smithos::ipc::DbusConnection conn;
    auto res = conn.connect(true);
    if (!res.ok()) return res;

    res = conn.requestName("org.smithos.systemagent");
    if (!res.ok()) return res;

    std::vector<std::string> reply;
    res = conn.callMethod("org.freedesktop.systemd1",
                          "/org/freedesktop/systemd1",
                          "org.freedesktop.systemd1.Manager",
                          "DisableUnitFiles", {"[" + name + "]", "true"}, reply);
    return res;
}

Result<std::string> ServiceCapability::getServiceLogs(const std::string& name, int lines) {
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

}
