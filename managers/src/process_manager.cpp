#include "smithos/managers/process_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/security_runtime.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <cerrno>
#include <pwd.h>
#include <limits.h>
#include <charconv>
#include <cmath>
#include <cstdint>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::ProcessInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

namespace fs = std::filesystem;

template <typename Integer>
static bool parseInteger(const std::string& raw, Integer& value) {
    const char* begin = raw.data();
    const char* end = begin + raw.size();
    while (begin != end && (*begin == ' ' || *begin == '\t' ||
           *begin == '\n' || *begin == '\r')) ++begin;
    while (end != begin && (end[-1] == ' ' || end[-1] == '\t' ||
           end[-1] == '\n' || end[-1] == '\r')) --end;
    if (begin == end) return false;
    const auto parsed = std::from_chars(begin, end, value, 10);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

static bool parseUptime(const std::string& raw, double& value) {
    char* end = nullptr;
    errno = 0;
    value = std::strtod(raw.c_str(), &end);
    return errno == 0 && end != raw.c_str() && std::isfinite(value) &&
           value >= 0.0 && (*end == ' ' || *end == '\t' ||
           *end == '\n' || *end == '\r' || *end == '\0');
}

static std::string readFile(const std::string& path) {
    constexpr std::size_t maximumProcRead = 2 * 1024 * 1024;
    std::ifstream file(path, std::ios::in | std::ios::binary);
    if (!file) return "";
    std::string content(maximumProcRead + 1, '\0');
    file.read(content.data(), static_cast<std::streamsize>(content.size()));
    const std::streamsize bytesRead = file.gcount();
    if (file.bad() || bytesRead < 0 ||
        static_cast<std::size_t>(bytesRead) > maximumProcRead) return "";
    content.resize(static_cast<std::size_t>(bytesRead));
    return content;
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

struct ProcStatFields {
    char state = '?';
    unsigned long userTicks = 0;
    unsigned long systemTicks = 0;
    unsigned long startTicks = 0;
};

// /proc/<pid>/stat wraps comm in parentheses, but comm itself may contain
// spaces and closing parentheses. Parse from the final ')' rather than
// splitting the entire record on spaces.
static bool parseProcStat(const std::string& contents, ProcStatFields& fields) {
    const auto close = contents.rfind(')');
    if (close == std::string::npos || close + 1 >= contents.size()) return false;

    std::istringstream stream(contents.substr(close + 1));
    std::vector<std::string> values;
    std::string value;
    while (stream >> value) values.push_back(value);

    // Values begin at field 3 (state). utime=14, stime=15, starttime=22.
    if (values.size() <= 19 || values[0].size() != 1) return false;
    if (!parseInteger(values[11], fields.userTicks) ||
        !parseInteger(values[12], fields.systemTicks) ||
        !parseInteger(values[19], fields.startTicks)) return false;
    fields.state = values[0][0];
    return true;
}

static Result<void> signalProcessWithPidFd(int pid, int signal) {
    if (pid <= 1 || signal <= 0 || signal >= NSIG) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "process signaling requires pid > 1 and a valid signal"));
    }
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
    const int pidfd = static_cast<int>(syscall(SYS_pidfd_open, pid, 0));
    if (pidfd < 0) return Result<void>(SmithError::fromErrno(errno));
    const int result = static_cast<int>(syscall(SYS_pidfd_send_signal, pidfd, signal, nullptr, 0));
    const int savedErrno = errno;
    close(pidfd);
    if (result != 0) return Result<void>(SmithError::fromErrno(savedErrno));
    return Result<void>(SmithError::Ok());
#else
    return Result<void>(SmithError(ErrorCategory::Service, 0,
        "safe process signaling requires Linux pidfd support"));
#endif
}

class ProcessManager::ProcessCapabilityImpl {
public:
    std::string getProcessName(int pid) {
        std::string comm = readFile("/proc/" + std::to_string(pid) + "/comm");
        if (!comm.empty() && comm.back() == '\n') comm.pop_back();
        return comm.empty() ? "unknown" : comm;
    }

    std::string getProcessUser(int pid) {
        std::string status = readFile("/proc/" + std::to_string(pid) + "/status");
        for (const auto& line : split(status, '\n')) {
            if (line.rfind("Uid:", 0) == 0) {
                std::istringstream fields(line.substr(4));
                unsigned long rawUid = 0;
                if (fields >> rawUid &&
                    rawUid <= static_cast<unsigned long>(std::numeric_limits<uid_t>::max())) {
                    const uid_t uid = static_cast<uid_t>(rawUid);
                    struct passwd pwd{};
                    struct passwd* entry = nullptr;
                    long bufferSize = sysconf(_SC_GETPW_R_SIZE_MAX);
                    if (bufferSize < 1024) bufferSize = 16384;
                    std::vector<char> buffer(static_cast<std::size_t>(bufferSize));
                    const int lookup = getpwuid_r(uid, &pwd, buffer.data(),
                                                  buffer.size(), &entry);
                    return lookup == 0 && entry && pwd.pw_name
                        ? std::string(pwd.pw_name) : std::to_string(uid);
                }
            }
        }
        return "unknown";
    }

    std::vector<std::string> getCmdline(int pid) {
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

    double getCpuPercent(int pid) {
        ProcStatFields fields;
        if (!parseProcStat(readFile("/proc/" + std::to_string(pid) + "/stat"), fields))
            return 0.0;

        long clk_tck = sysconf(_SC_CLK_TCK);
        if (clk_tck <= 0) return 0.0;

        std::string uptimeStr = readFile("/proc/uptime");
        if (uptimeStr.empty()) return 0.0;
        double uptime = 0.0;
        if (!parseUptime(uptimeStr, uptime)) return 0.0;
        const long double totalTicks =
            static_cast<long double>(fields.userTicks) +
            static_cast<long double>(fields.systemTicks);
        const double total_time = static_cast<double>(totalTicks / clk_tck);
        double seconds = uptime - (fields.startTicks / (double)clk_tck);
        if (seconds <= 0) return 0.0;

        return (total_time / seconds) * 100.0;
    }

    uint64_t getMemoryBytes(int pid) {
        std::string status = readFile("/proc/" + std::to_string(pid) + "/status");
        for (const auto& line : split(status, '\n')) {
            if (line.rfind("VmRSS:", 0) == 0) {
                auto parts = split(line, ' ');
                if (parts.size() >= 2) {
                    uint64_t kib = 0;
                    if (!parseInteger(parts[1], kib) ||
                        kib > std::numeric_limits<uint64_t>::max() / 1024) return 0;
                    return kib * 1024;
                }
            }
        }
        return 0;
    }

    std::string getProcessState(int pid) {
        ProcStatFields fields;
        if (!parseProcStat(readFile("/proc/" + std::to_string(pid) + "/stat"), fields))
            return "unknown";
        char state = fields.state;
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

    std::time_t getStartTime(int pid) {
        ProcStatFields fields;
        if (!parseProcStat(readFile("/proc/" + std::to_string(pid) + "/stat"), fields))
            return 0;
        long clk_tck = sysconf(_SC_CLK_TCK);
        if (clk_tck <= 0) return 0;
        std::string uptimeStr = readFile("/proc/uptime");
        if (uptimeStr.empty()) return 0;
        double uptime = 0.0;
        if (!parseUptime(uptimeStr, uptime) ||
            uptime > static_cast<double>(std::numeric_limits<time_t>::max())) return 0;
        time_t bootTime = time(nullptr) - static_cast<time_t>(uptime);
        return bootTime + static_cast<time_t>(fields.startTicks / clk_tck);
    }

    Result<std::vector<ProcessInfo>> listProcesses() {
        constexpr std::size_t maximumProcEntries = 65536;
        constexpr std::size_t maximumProcessResults = 32768;
        std::vector<ProcessInfo> result;
        std::size_t entriesVisited = 0;
        std::error_code iterationError;
        fs::directory_iterator entry("/proc", iterationError);
        const fs::directory_iterator end;
        if (iterationError) {
            return Result<std::vector<ProcessInfo>>(SmithError(
                ErrorCategory::Io, iterationError.value(),
                "failed to enumerate /proc: " + iterationError.message()));
        }

        while (entry != end) {
            if (++entriesVisited > maximumProcEntries) {
                return Result<std::vector<ProcessInfo>>(SmithError(
                    ErrorCategory::InvalidArgument, E2BIG,
                    "/proc enumeration exceeded the 65536-entry safety limit"));
            }
            std::error_code typeError;
            if (entry->is_directory(typeError) && !typeError) {
                const std::string name = entry->path().filename().string();
                int pid = 0;
                if (!name.empty()) {
                    const auto parsed = std::from_chars(
                        name.data(), name.data() + name.size(), pid, 10);
                    if (parsed.ec == std::errc{} &&
                        parsed.ptr == name.data() + name.size() && pid > 0) {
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
                            if (result.size() >= maximumProcessResults) {
                                return Result<std::vector<ProcessInfo>>(SmithError(
                                    ErrorCategory::InvalidArgument, E2BIG,
                                    "process listing exceeded the 32768-process safety limit"));
                            }
                            result.push_back(std::move(info));
                        } catch (const std::exception&) {
                            // Processes can exit or become inaccessible during /proc scans.
                        }
                    }
                }
            }

            entry.increment(iterationError);
            if (iterationError) {
                return Result<std::vector<ProcessInfo>>(SmithError(
                    ErrorCategory::Io, iterationError.value(),
                    "failed while enumerating /proc: " + iterationError.message()));
            }
        }
        return Result<std::vector<ProcessInfo>>(std::move(result));
    }

    Result<ProcessInfo> getProcessInfo(int pid) {
        if (pid <= 0) {
            return Result<ProcessInfo>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "process PID must be positive"));
        }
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

    Result<int> startProcess(const std::string& command, const std::vector<std::string>& args) {
        // The system daemon may run as root. Never launch caller-selected
        // executables with daemon credentials; a user-session launch broker
        // must supply a verified desktop UID before this capability is enabled.
        if (geteuid() == 0) {
            return Result<int>(SmithError(ErrorCategory::Permission, 0,
                "process launch is disabled in the privileged daemon until a verified user-session launcher is available"));
        }
        if (command.empty() || command.size() > 4096 || args.size() > 128) {
            return Result<int>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "process command or argument count exceeds its allowed bounds"));
        }
        std::size_t totalArgumentBytes = command.size();
        for (const auto& argument : args) {
            if (argument.size() > 4096 ||
                totalArgumentBytes > 64 * 1024 - argument.size()) {
                return Result<int>(SmithError(ErrorCategory::InvalidArgument, E2BIG,
                    "process argument data exceeds the 64 KiB limit"));
            }
            totalArgumentBytes += argument.size();
        }

        // Construct argv before fork. The system daemon is multithreaded,
        // and heap allocation in the post-fork child can deadlock on allocator
        // locks owned by threads that were not copied into the child.
        std::vector<char*> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char*>(command.c_str()));
        for (const auto& arg : args) {
            argv.push_back(const_cast<char*>(arg.c_str()));
        }
        argv.push_back(nullptr);

        pid_t pid = fork();
        if (pid < 0) {
            return Result<int>(SmithError::fromErrno(errno));
        }
        if (pid == 0) {
            execvp(command.c_str(), argv.data());
            _exit(127);
        }
        return Result<int>(pid);
    }

    Result<void> terminateProcess(int pid, int signal) {
        return signalProcessWithPidFd(pid, signal);
    }

    Result<void> killProcess(int pid) {
        return terminateProcess(pid, SIGKILL);
    }

    Result<std::vector<ProcessInfo>> getProcessesByUser(const std::string& user) {
        auto all = listProcesses();
        if (!all.ok()) return all;
        std::vector<ProcessInfo> result;
        for (const auto& p : all.value()) {
            if (p.user == user) result.push_back(p);
        }
        return Result<std::vector<ProcessInfo>>(std::move(result));
    }

    Result<std::vector<ProcessInfo>> getProcessesByName(const std::string& name) {
        auto all = listProcesses();
        if (!all.ok()) return all;
        std::vector<ProcessInfo> result;
        for (const auto& p : all.value()) {
            if (p.name.find(name) != std::string::npos) result.push_back(p);
        }
        return Result<std::vector<ProcessInfo>>(std::move(result));
    }
};

ProcessManager::ProcessManager()
    : ManagerService("processes", "org.smithos.ProcessManager", "/org/smithos/ProcessManager"),
      impl_(std::make_unique<ProcessCapabilityImpl>()) {}

Result<void> ProcessManager::registerSecurityOperations() {
    if (!securityRuntime()) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "process manager has no shared security runtime"));
    }

    const auto registerOperation = [this](
        const std::string& operation,
        smithos::security::ApprovalDispatcher::Executor executor) -> Result<void> {
        return securityRuntime()->registerApprovedOperation(operation, std::move(executor));
    };

    auto registered = registerOperation(
        "process.start",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 ||
                !std::holds_alternative<std::vector<std::string>>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "process.start expects one string-array argument"));
            }
            const auto& commandLine = std::get<std::vector<std::string>>(args[0]);
            if (commandLine.empty() || commandLine.front().empty()) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "process.start requires a non-empty executable"));
            }
            std::vector<std::string> processArgs(commandLine.begin() + 1, commandLine.end());
            auto result = executeApprovedMutation("process.start", [&] { return startProcess(commandLine.front(), processArgs); });
            if (!result.ok()) return Result<void>(result.error());
            return Result<void>(SmithError::Ok());
        });
    if (!registered.ok()) return registered;

    registered = registerOperation(
        "process.terminate",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 2 ||
                !std::holds_alternative<int32_t>(args[0]) ||
                !std::holds_alternative<int32_t>(args[1])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "process.terminate expects PID and signal integers"));
            }
            return executeApprovedMutation("process.terminate", [&] { return terminateProcess(std::get<int32_t>(args[0]), std::get<int32_t>(args[1])); });
        });
    if (!registered.ok()) return registered;

    return registerOperation(
        "process.kill",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 || !std::holds_alternative<int32_t>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "process.kill expects one PID integer"));
            }
            return executeApprovedMutation("process.kill", [&] { return killProcess(std::get<int32_t>(args[0])); });
        });
}

Result<void> ProcessManager::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"ListProcesses", "", "as",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = listProcesses();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             std::vector<std::string> out;
             for (const auto& p : res.value()) out.push_back(std::to_string(p.pid));
             return Result<std::vector<std::string>>(std::move(out));
         }},
        {"GetProcessInfo", "i", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             int pid = 0;
             if (args.size() != 1 || !parseInteger(args[0], pid) || pid <= 0) {
                 return Result<std::vector<std::string>>(SmithError(
                     ErrorCategory::InvalidArgument, 0, "GetProcessInfo requires a valid positive PID"));
             }
             auto res = getProcessInfo(pid);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value().name});
         }},
        {"StartProcess", "as", "i", {},
         [this](const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 1 ||
                 !std::holds_alternative<std::vector<std::string>>(args.front())) {
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::InvalidArgument, 0,
                     "StartProcess expects one string-array argument"));
             }

             const auto& commandLine =
                 std::get<std::vector<std::string>>(args.front());
             if (commandLine.empty() || commandLine.front().empty()) {
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::InvalidArgument, 0,
                     "StartProcess requires a non-empty executable"));
             }

             std::vector<std::string> processArgs(commandLine.begin() + 1,
                                                  commandLine.end());
             auto result = startProcess(commandLine.front(), processArgs);
             if (!result.ok()) {
                 return Result<std::vector<smithos::ipc::DBusValue>>(result.error());
             }
             return Result<std::vector<smithos::ipc::DBusValue>>(
                 std::vector<smithos::ipc::DBusValue>{
                     static_cast<int32_t>(result.value())});
         }},
        {"TerminateProcess", "ii", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             int pid = 0;
             int signal = 15;
             if (args.size() != 2 || !parseInteger(args[0], pid) ||
                 !parseInteger(args[1], signal)) {
                 return Result<std::vector<std::string>>(SmithError(
                     ErrorCategory::InvalidArgument, 0, "TerminateProcess requires a valid PID and signal"));
             }
             auto res = terminateProcess(pid, signal);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"KillProcess", "i", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             int pid = 0;
             if (args.size() != 1 || !parseInteger(args[0], pid) || pid <= 0) {
                 return Result<std::vector<std::string>>(SmithError(
                     ErrorCategory::InvalidArgument, 0, "KillProcess requires a valid positive PID"));
             }
             auto res = killProcess(pid);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"GetProcessesByUser", "s", "as",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "GetProcessesByUser expects one username"));
             auto res = getProcessesByUser(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             std::vector<std::string> out;
             for (const auto& p : res.value()) out.push_back(std::to_string(p.pid));
             return Result<std::vector<std::string>>(std::move(out));
         }},
        {"GetProcessesByName", "s", "as",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "GetProcessesByName expects one process name"));
             auto res = getProcessesByName(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             std::vector<std::string> out;
             for (const auto& p : res.value()) out.push_back(std::to_string(p.pid));
             return Result<std::vector<std::string>>(std::move(out));
         }},
    };

    std::vector<DBusSignalInfo> signals = {
        {"ProcessStarted", "is"},
        {"ProcessTerminated", "i"},
        {"ProcessCpuHigh", "id"},
        {"ProcessMemoryHigh", "id"},
    };

    return dbus().registerObject(dbusPath(), dbusInterface(), methods, signals);
}

Result<void> ProcessManager::unregisterMethods() {
    return dbus().unregisterObject(dbusPath());
}

Result<std::vector<ProcessInfo>> ProcessManager::listProcesses() {
    return impl_->listProcesses();
}

Result<ProcessInfo> ProcessManager::getProcessInfo(int pid) {
    return impl_->getProcessInfo(pid);
}

Result<int> ProcessManager::startProcess(const std::string& command, const std::vector<std::string>& args) {
    if (!isApprovedMutation("process.start")) return Result<int>(directMutationDenied("process.start"));
    return impl_->startProcess(command, args);
}

Result<void> ProcessManager::terminateProcess(int pid, int signal) {
    if (!isApprovedMutation("process.terminate")) return Result<void>(directMutationDenied("process.terminate"));
    return impl_->terminateProcess(pid, signal);
}

Result<void> ProcessManager::killProcess(int pid) {
    if (!isApprovedMutation("process.kill")) return Result<void>(directMutationDenied("process.kill"));
    return impl_->killProcess(pid);
}

Result<std::vector<ProcessInfo>> ProcessManager::getProcessesByUser(const std::string& user) {
    return impl_->getProcessesByUser(user);
}

Result<std::vector<ProcessInfo>> ProcessManager::getProcessesByName(const std::string& name) {
    return impl_->getProcessesByName(name);
}

ProcessManager::~ProcessManager() = default;

}
