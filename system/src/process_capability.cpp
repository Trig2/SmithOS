#include "smithos/system/process_capability.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>
#include <pwd.h>
#include <cerrno>

namespace smithos::system {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

namespace fs = std::filesystem;

static std::string readFile(const std::string& path) {
    std::ifstream file(path);
    if (!file) return "";
    std::stringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

static std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> result;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, delim)) {
        result.push_back(item);
    }
    return result;
}

static std::string getProcessName(int pid) {
    std::string comm = readFile("/proc/" + std::to_string(pid) + "/comm");
    if (!comm.empty() && comm.back() == '\n') comm.pop_back();
    return comm.empty() ? "unknown" : comm;
}

static std::string getProcessUser(int pid) {
    std::string status = readFile("/proc/" + std::to_string(pid) + "/status");
    for (const auto& line : split(status, '\n')) {
        if (line.rfind("Uid:", 0) == 0) {
            auto parts = split(line, '\t');
            if (parts.size() >= 2) {
                uid_t uid = std::stoul(parts[1]);
                struct passwd* pw = getpwuid(uid);
                return pw ? pw->pw_name : std::to_string(uid);
            }
        }
    }
    return "unknown";
}

static std::vector<std::string> getCmdline(int pid) {
    std::string cmdline = readFile("/proc/" + std::to_string(pid) + "/cmdline");
    std::vector<std::string> args;
    std::string current;
    for (char c : cmdline) {
        if (c == '\0') {
            if (!current.empty()) {
                args.push_back(current);
                current.clear();
            }
        } else {
            current += c;
        }
    }
    if (!current.empty()) args.push_back(current);
    return args.empty() ? std::vector<std::string>{getProcessName(pid)} : args;
}

static double getCpuPercent(int pid) {
    std::string stat = readFile("/proc/" + std::to_string(pid) + "/stat");
    auto parts = split(stat, ' ');
    if (parts.size() < 22) return 0.0;

    unsigned long utime = std::stoul(parts[13]);
    unsigned long stime = std::stoul(parts[14]);
    unsigned long starttime = std::stoul(parts[21]);

    long clk_tck = sysconf(_SC_CLK_TCK);
    if (clk_tck <= 0) return 0.0;

    std::string uptimeStr = readFile("/proc/uptime");
    double uptime = std::stod(uptimeStr);
    double total_time = (utime + stime) / (double)clk_tck;
    double seconds = uptime - (starttime / (double)clk_tck);
    if (seconds <= 0) return 0.0;

    return (total_time / seconds) * 100.0;
}

static uint64_t getMemoryBytes(int pid) {
    std::string status = readFile("/proc/" + std::to_string(pid) + "/status");
    for (const auto& line : split(status, '\n')) {
        if (line.rfind("VmRSS:", 0) == 0) {
            auto parts = split(line, ' ');
            if (parts.size() >= 2) {
                return std::stoull(parts[1]) * 1024;
            }
        }
    }
    return 0;
}

static std::string getProcessState(int pid) {
    std::string stat = readFile("/proc/" + std::to_string(pid) + "/stat");
    auto parts = split(stat, ' ');
    if (parts.size() < 3) return "unknown";
    char state = parts[2][0];
    switch (state) {
        case 'R': return "running";
        case 'S': return "sleeping";
        case 'D': return "disk sleep";
        case 'Z': return "zombie";
        case 'T': return "stopped";
        case 't': return "tracing stop";
        case 'X': return "dead";
        case 'x': return "dead";
        case 'K': return "wakekill";
        case 'W': return "waking";
        case 'P': return "parked";
        default: return std::string(1, state);
    }
}

static std::time_t getStartTime(int pid) {
    std::string stat = readFile("/proc/" + std::to_string(pid) + "/stat");
    auto parts = split(stat, ' ');
    if (parts.size() < 22) return 0;
    unsigned long starttime = std::stoul(parts[21]);
    long clk_tck = sysconf(_SC_CLK_TCK);
    std::string uptimeStr = readFile("/proc/uptime");
    double uptime = std::stod(uptimeStr);
    time_t bootTime = time(nullptr) - (time_t)uptime;
    return bootTime + (starttime / clk_tck);
}

Result<std::vector<ProcessInfo>> ProcessCapability::listProcesses() {
    std::vector<ProcessInfo> result;
    try {
        for (const auto& entry : fs::directory_iterator("/proc")) {
            if (!entry.is_directory()) continue;
            std::string name = entry.path().filename().string();
            bool isDigit = true;
            for (char c : name) {
                if (!std::isdigit(c)) { isDigit = false; break; }
            }
            if (!isDigit) continue;

            int pid = std::stoi(name);
            try {
                ProcessInfo info;
                info.pid = pid;
                info.name = getProcessName(pid);
                info.user = getProcessUser(pid);
                info.cpuPercent = getCpuPercent(pid);
                info.memoryBytes = getMemoryBytes(pid);
                info.state = getProcessState(pid);
                info.startTime = getStartTime(pid);
                info.cmdline = getCmdline(pid);
                result.push_back(std::move(info));
            } catch (const std::exception&) {
                // Skip processes that can't be read
                continue;
            }
        }
        return Result<std::vector<ProcessInfo>>(std::move(result));
    } catch (const std::exception& ex) {
        return Result<std::vector<ProcessInfo>>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<ProcessInfo> ProcessCapability::getProcessInfo(int pid) {
    std::string path = "/proc/" + std::to_string(pid);
    if (!fs::exists(path)) {
        return Result<ProcessInfo>(SmithError(ErrorCategory::NotFound, 0,
            "process not found: " + std::to_string(pid)));
    }

    try {
        ProcessInfo info;
        info.pid = pid;
        info.name = getProcessName(pid);
        info.user = getProcessUser(pid);
        info.cpuPercent = getCpuPercent(pid);
        info.memoryBytes = getMemoryBytes(pid);
        info.state = getProcessState(pid);
        info.startTime = getStartTime(pid);
        info.cmdline = getCmdline(pid);

        return Result<ProcessInfo>(std::move(info));
    } catch (const std::exception& ex) {
        return Result<ProcessInfo>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<int> ProcessCapability::startProcess(const std::string& command, const std::vector<std::string>& args) {
    if (command.empty()) {
        return Result<int>(SmithError(ErrorCategory::InvalidArgument, 0,
            "process command must not be empty"));
    }

    pid_t pid = fork();
    if (pid < 0) {
        return Result<int>(SmithError::fromErrno(errno));
    }
    if (pid == 0) {
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(command.c_str()));
        for (const auto& arg : args) {
            argv.push_back(const_cast<char*>(arg.c_str()));
        }
        argv.push_back(nullptr);
        execvp(command.c_str(), argv.data());
        _exit(127);
    }
    return Result<int>(pid);
}

Result<void> ProcessCapability::terminateProcess(int pid, int signal) {
    if (pid <= 1 || signal <= 0 || signal >= NSIG) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "process termination requires pid > 1 and a valid signal"));
    }
    if (kill(pid, signal) != 0) {
        return Result<void>(SmithError::fromErrno(errno));
    }
    return Result<void>(SmithError::Ok());
}

Result<void> ProcessCapability::killProcess(int pid) {
    return terminateProcess(pid, SIGKILL);
}

}
