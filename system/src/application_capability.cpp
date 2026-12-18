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
    auto appResult = getApplicationInfo(id);
    if (!appResult.ok()) return Result<int>(appResult.error());

    ApplicationInfo app = appResult.value();
    if (app.exec.empty()) {
        return Result<int>(SmithError(ErrorCategory::InvalidArgument, 0,
            "application has no exec command: " + id));
    }

    std::vector<std::string> parts;
    std::stringstream ss(app.exec);
    std::string part;
    while (ss >> part) {
        if (part != "%f" && part != "%u" && part != "%F" && part != "%U") {
            parts.push_back(part);
        }
    }
    if (parts.empty()) {
        return Result<int>(SmithError(ErrorCategory::InvalidArgument, 0,
            "invalid exec command: " + app.exec));
    }

    pid_t pid = fork();
    if (pid < 0) {
        return Result<int>(SmithError::fromErrno(errno));
    }
    if (pid == 0) {
        std::vector<char*> argv;
        for (const auto& p : parts) {
            argv.push_back(const_cast<char*>(p.c_str()));
        }
        argv.push_back(nullptr);
        execvp(parts[0].c_str(), argv.data());
        _exit(127);
    }
    return Result<int>(pid);
}

Result<void> ApplicationCapability::terminateApplication(int pid) {
    if (kill(pid, SIGTERM) != 0) {
        return Result<void>(SmithError::fromErrno(errno));
    }
    return Result<void>(SmithError::Ok());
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
