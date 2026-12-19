#include "smithos/system/application_capability.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <unistd.h>
#include <sys/wait.h>
#include <pwd.h>
#include <grp.h>

namespace smithos::system {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

namespace fs = std::filesystem;

static std::vector<std::string> getDesktopDirs() {
    std::vector<std::string> dirs;
    const char* dataDirs = std::getenv("XDG_DATA_DIRS");
    std::string dirsStr = dataDirs ? dataDirs : "/usr/local/share:/usr/share";
    std::stringstream ss(dirsStr);
    std::string dir;
    while (std::getline(ss, dir, ':')) {
        dirs.push_back(dir + "/applications");
    }
    return dirs;
}

static ApplicationInfo parseDesktopFile(const fs::path& path) {
    ApplicationInfo info;
    info.id = path.stem().string();
    info.name = info.id;
    info.exec = "";
    info.icon = "";
    info.terminal = false;
    info.categories.clear();
    info.description = "";

    std::ifstream file(path);
    std::string line;
    bool inDesktopEntry = false;

    while (std::getline(file, line)) {
        if (line == "[Desktop Entry]") {
            inDesktopEntry = true;
            continue;
        }
        if (line.size() > 0 && line[0] == '[' && line != "[Desktop Entry]") {
            inDesktopEntry = false;
            continue;
        }
        if (!inDesktopEntry) continue;

        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = line.substr(0, eq);
        std::string value = line.substr(eq + 1);

        if (key == "Name") info.name = value;
        else if (key == "Exec") info.exec = value;
        else if (key == "Icon") info.icon = value;
        else if (key == "Terminal") info.terminal = (value == "true");
        else if (key == "Categories") {
            std::stringstream ss(value);
            std::string cat;
            while (std::getline(ss, cat, ';')) {
                if (!cat.empty()) info.categories.push_back(cat);
            }
        }
        else if (key == "Comment") info.description = value;
    }

    return info;
}

Result<std::vector<ApplicationInfo>> ApplicationCapability::listApplications() {
    std::vector<ApplicationInfo> result;
    try {
        for (const auto& dir : getDesktopDirs()) {
            if (!fs::exists(dir) || !fs::is_directory(dir)) continue;
            for (const auto& entry : fs::directory_iterator(dir)) {
                if (entry.path().extension() == ".desktop") {
                    result.push_back(parseDesktopFile(entry.path()));
                }
            }
        }
        return Result<std::vector<ApplicationInfo>>(std::move(result));
    } catch (const std::exception& ex) {
        return Result<std::vector<ApplicationInfo>>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<ApplicationInfo> ApplicationCapability::getApplicationInfo(const std::string& id) {
    for (const auto& dir : getDesktopDirs()) {
        fs::path path = fs::path(dir) / (id + ".desktop");
        if (fs::exists(path)) {
            return Result<ApplicationInfo>(parseDesktopFile(path));
        }
    }
    return Result<ApplicationInfo>(SmithError(ErrorCategory::NotFound, 0,
        "application not found: " + id));
}

Result<int> ApplicationCapability::launchApplication(const std::string& id) {
    (void)id;
    // This low-level capability has no verified D-Bus caller, logind session,
    // approval binding, or broker receipt. Direct fork/exec here would bypass
    // the application runtime's security boundary.
    return Result<int>(SmithError(ErrorCategory::Service, ENOTSUP,
        "direct application launch is disabled; use the verified per-session application runtime"));
}

Result<void> ApplicationCapability::terminateApplication(int pid) {
    (void)pid;
    // PID-only signaling is vulnerable to PID reuse and cannot prove that the
    // target belongs to a tracked SmithOS application execution.
    return Result<void>(SmithError(ErrorCategory::Service, ENOTSUP,
        "PID-only application termination is disabled; use a tracked process incarnation"));
}
Result<void> ApplicationCapability::installPackage(const std::string& packageName) {
    pid_t pid = fork();
    if (pid < 0) {
        return Result<void>(SmithError::fromErrno(errno));
    }
    if (pid == 0) {
        execl("/usr/bin/apt", "apt", "install", "-y", packageName.c_str(), (char*)nullptr);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return Result<void>(SmithError(ErrorCategory::Service, WEXITSTATUS(status),
            "package install failed: " + packageName));
    }
    return Result<void>(SmithError::Ok());
}

Result<void> ApplicationCapability::removePackage(const std::string& packageName) {
    pid_t pid = fork();
    if (pid < 0) {
        return Result<void>(SmithError::fromErrno(errno));
    }
    if (pid == 0) {
        execl("/usr/bin/apt", "apt", "remove", "-y", packageName.c_str(), (char*)nullptr);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return Result<void>(SmithError(ErrorCategory::Service, WEXITSTATUS(status),
            "package remove failed: " + packageName));
    }
    return Result<void>(SmithError::Ok());
}

}
