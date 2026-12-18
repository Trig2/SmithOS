#include "smithos/managers/power_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/security_runtime.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <unistd.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <charconv>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

template <typename Integer>
static bool parseSysfsInteger(const std::string& raw, Integer& value) {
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

static std::string readFile(const std::string& path) {
    constexpr std::size_t maximumSysfsRead = 64 * 1024;
    std::ifstream file(path, std::ios::in | std::ios::binary);
    if (!file) return "";
    std::string content(maximumSysfsRead + 1, '\0');
    file.read(content.data(), static_cast<std::streamsize>(content.size()));
    const std::streamsize bytesRead = file.gcount();
    if (file.bad() || bytesRead < 0 ||
        static_cast<std::size_t>(bytesRead) > maximumSysfsRead) return "";
    content.resize(static_cast<std::size_t>(bytesRead));
    return content;
}

static Result<std::vector<std::filesystem::directory_entry>> listSysfsEntries(
    const std::filesystem::path& path) {
    constexpr std::size_t maximumEntries = 1024;
    std::vector<std::filesystem::directory_entry> entries;
    std::error_code error;
    std::filesystem::directory_iterator it(path, error);
    const std::filesystem::directory_iterator end;
    if (error)
        return Result<std::vector<std::filesystem::directory_entry>>(SmithError(
            ErrorCategory::Io, error.value(),
            "failed to enumerate " + path.string() + ": " + error.message()));
    while (it != end) {
        if (entries.size() >= maximumEntries)
            return Result<std::vector<std::filesystem::directory_entry>>(SmithError(
                ErrorCategory::InvalidArgument, E2BIG,
                "sysfs directory exceeds the 1024-entry limit: " + path.string()));
        entries.push_back(*it);
        it.increment(error);
        if (error)
            return Result<std::vector<std::filesystem::directory_entry>>(SmithError(
                ErrorCategory::Io, error.value(),
                "failed while enumerating " + path.string() + ": " + error.message()));
    }
    return Result<std::vector<std::filesystem::directory_entry>>(std::move(entries));
}

class PowerManager::PowerCapabilityImpl {
public:
    struct BatteryInfo {
        std::string name;
        int percent = 0;
        std::string state = "unknown";
        int timeRemaining = -1;
        bool present = false;
    };

    Result<BatteryInfo> getBattery() {
        BatteryInfo info;
        auto entries = listSysfsEntries("/sys/class/power_supply");
        if (!entries.ok()) return Result<BatteryInfo>(entries.error());
        for (const auto& entry : entries.value()) {
            std::string name = entry.path().filename().string();
            std::string type = readFile(entry.path() / "type");
            if (!type.empty() && type.back() == '\n') type.pop_back();

            if (type == "Battery") {
                info.present = true;
                info.name = name;
                std::string capacityStr = readFile(entry.path() / "capacity");
                int capacity = 0;
                if (parseSysfsInteger(capacityStr, capacity) &&
                    capacity >= 0 && capacity <= 100) {
                    info.percent = capacity;
                }
                std::string status = readFile(entry.path() / "status");
                if (!status.empty() && status.back() == '\n') status.pop_back();
                info.state = status;

                std::string energyNow = readFile(entry.path() / "energy_now");
                std::string powerNow = readFile(entry.path() / "power_now");
                if (!energyNow.empty() && !powerNow.empty()) {
                    uint64_t energy = 0;
                    uint64_t power = 0;
                    if (parseSysfsInteger(energyNow, energy) &&
                        parseSysfsInteger(powerNow, power) && power > 0) {
                        const long double minutes =
                            (static_cast<long double>(energy) * 60.0L) /
                            static_cast<long double>(power);
                        if (minutes >= 0.0L &&
                            minutes <= static_cast<long double>(std::numeric_limits<int>::max())) {
                            info.timeRemaining = static_cast<int>(minutes);
                        }
                    }
                }
                break;
            }
        }
        return Result<BatteryInfo>(std::move(info));
    }

    Result<std::string> getBatteryInfo() {
        auto battery = getBattery();
        if (!battery.ok()) return Result<std::string>(battery.error());
        const auto& info = battery.value();
        if (!info.present) {
            return Result<std::string>("No battery found");
        }
        std::stringstream ss;
        ss << "Battery: " << info.name << "\n";
        ss << "  Percent: " << info.percent << "%\n";
        ss << "  State: " << info.state << "\n";
        ss << "  Time Remaining: " << (info.timeRemaining >= 0 ? std::to_string(info.timeRemaining) + " min" : "Unknown") << "\n";
        return Result<std::string>(ss.str());
    }

    Result<int> getBatteryPercent() {
        auto battery = getBattery();
        if (!battery.ok()) return Result<int>(battery.error());
        if (!battery.value().present) {
            return Result<int>(SmithError(ErrorCategory::NotFound, 0, "no battery"));
        }
        return Result<int>(battery.value().percent);
    }

    Result<std::string> getBatteryState() {
        auto battery = getBattery();
        if (!battery.ok()) return Result<std::string>(battery.error());
        if (!battery.value().present) {
            return Result<std::string>(SmithError(ErrorCategory::NotFound, 0, "no battery"));
        }
        return Result<std::string>(battery.value().state);
    }

    Result<int> getTimeRemaining() {
        auto battery = getBattery();
        if (!battery.ok()) return Result<int>(battery.error());
        if (!battery.value().present) {
            return Result<int>(SmithError(ErrorCategory::NotFound, 0, "no battery"));
        }
        return Result<int>(battery.value().timeRemaining);
    }

    Result<bool> isOnBattery() {
        auto battery = getBattery();
        if (!battery.ok()) return Result<bool>(battery.error());
        if (!battery.value().present) {
            return Result<bool>(false);
        }
        return Result<bool>(battery.value().state == "discharging");
    }

    Result<void> runSystemctl(const char* action) {
        const pid_t pid = fork();
        if (pid < 0) return Result<void>(SmithError::fromErrno(errno));
        if (pid == 0) {
            execl("/usr/bin/systemctl", "systemctl", action,
                  static_cast<char*>(nullptr));
            _exit(errno == ENOENT ? 127 : 126);
        }
        int status = 0;
        pid_t waited;
        do { waited = waitpid(pid, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited < 0) return Result<void>(SmithError::fromErrno(errno));
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
            return Result<void>(SmithError(ErrorCategory::Service, code,
                std::string("systemctl ") + action + " failed"));
        }
        return Result<void>(SmithError::Ok());
    }

    Result<void> suspend() { return runSystemctl("suspend"); }
    Result<void> hibernate() { return runSystemctl("hibernate"); }
    Result<void> shutdown() { return runSystemctl("poweroff"); }
    Result<void> reboot() { return runSystemctl("reboot"); }

    Result<void> setBrightness(int percent) {
        if (percent < 0 || percent > 100) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0, "brightness must be 0-100"));
        }
        auto entries = listSysfsEntries("/sys/class/backlight");
        if (!entries.ok()) return Result<void>(entries.error());
        for (const auto& entry : entries.value()) {
            std::string maxStr = readFile(entry.path() / "max_brightness");
            if (!maxStr.empty()) {
                int maxBrightness = 0;
                if (!parseSysfsInteger(maxStr, maxBrightness)) continue;
                if (maxBrightness <= 0) continue;
                const int brightness = static_cast<int>(
                    (static_cast<int64_t>(maxBrightness) * percent) / 100);
                std::ofstream file(entry.path() / "brightness");
                if (file.is_open()) {
                    file << brightness;
                    return Result<void>(SmithError::Ok());
                }
            }
        }
        return Result<void>(SmithError(ErrorCategory::NotFound, 0, "no backlight device"));
    }

    Result<int> getBrightness() {
        auto entries = listSysfsEntries("/sys/class/backlight");
        if (!entries.ok()) return Result<int>(entries.error());
        for (const auto& entry : entries.value()) {
            std::string maxStr = readFile(entry.path() / "max_brightness");
            std::string curStr = readFile(entry.path() / "brightness");
            if (!maxStr.empty() && !curStr.empty()) {
                int maxBrightness = 0;
                int curBrightness = 0;
                if (!parseSysfsInteger(maxStr, maxBrightness) ||
                    !parseSysfsInteger(curStr, curBrightness) ||
                    maxBrightness <= 0 || curBrightness < 0 ||
                    curBrightness > maxBrightness) continue;
                return Result<int>(static_cast<int>(
                    (static_cast<int64_t>(curBrightness) * 100) / maxBrightness));
            }
        }
        return Result<int>(SmithError(ErrorCategory::NotFound, 0, "no backlight device"));
    }

    Result<std::vector<std::string>> getPowerProfiles() {
        // Keep a conservative fallback for systems without power-profiles-daemon.
        std::vector<std::string> profiles = {"performance", "balanced", "power-saver"};
        int pipefd[2];
        if (pipe2(pipefd, O_CLOEXEC) != 0) return Result<std::vector<std::string>>(std::move(profiles));

        const pid_t pid = fork();
        if (pid < 0) {
            close(pipefd[0]);
            close(pipefd[1]);
            return Result<std::vector<std::string>>(std::move(profiles));
        }
        if (pid == 0) {
            close(pipefd[0]);
            if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(126);
            close(pipefd[1]);
            execl("/usr/bin/powerprofilesctl", "powerprofilesctl", "list",
                   static_cast<char*>(nullptr));
            _exit(127);
        }

        close(pipefd[1]);
        std::string output;
        constexpr size_t maximumProfileOutput = 64 * 1024;
        bool outputTruncated = false;
        char buffer[512];
        ssize_t count;
        while (true) {
            count = read(pipefd[0], buffer, sizeof(buffer));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            const size_t available = maximumProfileOutput > output.size()
                ? maximumProfileOutput - output.size() : 0;
            const size_t captured = std::min(available, static_cast<size_t>(count));
            if (captured > 0) output.append(buffer, captured);
            if (captured < static_cast<size_t>(count)) outputTruncated = true;
        }
        close(pipefd[0]);
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);

        if (waited < 0 || outputTruncated || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            return Result<std::vector<std::string>>(std::move(profiles));
        }

        const std::vector<std::string> supportedProfiles = {
            "performance", "balanced", "power-saver"
        };
        std::vector<std::string> detected;
        std::stringstream lines(output);
        std::string line;
        while (std::getline(lines, line)) {
            const auto marker = line.find('*');
            if (marker == std::string::npos) continue;
            line = line.substr(marker + 1);
            const auto first = line.find_first_not_of(" \\t");
            if (first == std::string::npos) continue;
            line = line.substr(first);
            const auto last = line.find_first_of(": \\t");
            if (last != std::string::npos) line.resize(last);
            if (std::find(supportedProfiles.begin(), supportedProfiles.end(), line) !=
                supportedProfiles.end() &&
                std::find(detected.begin(), detected.end(), line) == detected.end()) {
                detected.push_back(line);
            }
        }
        if (!detected.empty()) profiles = std::move(detected);
        return Result<std::vector<std::string>>(std::move(profiles));
    }

    Result<void> setPowerProfile(const std::string& profile) {
        // Accept only the standard profile identifiers. Never interpolate
        // caller-controlled input into a shell command.
        static const std::vector<std::string> allowedProfiles = {
            "performance", "balanced", "power-saver"
        };
        if (std::find(allowedProfiles.begin(), allowedProfiles.end(), profile) ==
            allowedProfiles.end()) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "unsupported power profile: " + profile));
        }

        const pid_t pid = fork();
        if (pid < 0) {
            return Result<void>(SmithError::fromErrno(errno));
        }
        if (pid == 0) {
            execl("/usr/bin/powerprofilesctl", "powerprofilesctl", "set",
                   profile.c_str(), static_cast<char*>(nullptr));
            _exit(127);
        }

        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);

        if (waited < 0) {
            return Result<void>(SmithError::fromErrno(errno));
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            const int exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            return Result<void>(SmithError(ErrorCategory::Service, exitCode,
                "powerprofilesctl failed to set profile: " + profile));
        }
        return Result<void>(SmithError::Ok());
    }
};

PowerManager::PowerManager()
    : ManagerService("power", "org.smithos.PowerManager", "/org/smithos/PowerManager"),
      impl_(std::make_unique<PowerCapabilityImpl>()) {}

Result<void> PowerManager::registerSecurityOperations() {
    if (!securityRuntime()) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "power manager has no shared security runtime"));
    }

    auto registered = securityRuntime()->registerApprovedOperation(
        "power.brightness",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 || !std::holds_alternative<int32_t>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "power.brightness expects one integer percentage"));
            }
            return executeApprovedMutation("power.brightness", [&] { return setBrightness(std::get<int32_t>(args[0])); });
        });
    if (!registered.ok()) return registered;

    const auto registerPowerAction = [this](const std::string& operation,
                                                   std::function<Result<void>()> action) {
        return securityRuntime()->registerApprovedOperation(operation,
            [this, operation, action = std::move(action)](
                const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
                if (!args.empty()) return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    operation + " does not accept arguments"));
                return executeApprovedMutation(operation, action);
            });
    };
    registered = registerPowerAction("power.suspend", [this] { return suspend(); });
    if (!registered.ok()) return registered;
    registered = registerPowerAction("power.hibernate", [this] { return hibernate(); });
    if (!registered.ok()) return registered;
    registered = registerPowerAction("power.shutdown", [this] { return requestShutdown(); });
    if (!registered.ok()) return registered;
    registered = registerPowerAction("power.reboot", [this] { return reboot(); });
    if (!registered.ok()) return registered;

    return securityRuntime()->registerApprovedOperation(
        "power.profile",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 || !std::holds_alternative<std::string>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "power.profile expects one profile identifier"));
            }
            return executeApprovedMutation("power.profile", [&] { return setPowerProfile(std::get<std::string>(args[0])); });
        });
}

Result<void> PowerManager::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"GetBatteryInfo", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getBatteryInfo();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
        {"GetBatteryPercent", "", "i", {},
         [this](const std::vector<smithos::ipc::DBusValue>&) -> Result<std::vector<smithos::ipc::DBusValue>> {
             auto res = getBatteryPercent();
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>({smithos::ipc::DBusValue{static_cast<int32_t>(res.value())}});
         }},
        {"GetBatteryState", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getBatteryState();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
        {"GetTimeRemaining", "", "i",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getTimeRemaining();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({std::to_string(res.value())});
         }},
        {"IsOnBattery", "", "b", {},
         [this](const std::vector<smithos::ipc::DBusValue>&) -> Result<std::vector<smithos::ipc::DBusValue>> {
             auto res = isOnBattery();
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>({smithos::ipc::DBusValue{res.value()}});
         }},
        {"Suspend", "", "",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = suspend();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"Hibernate", "", "",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = hibernate();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"Shutdown", "", "",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = requestShutdown();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"Reboot", "", "",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = reboot();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"SetBrightness", "i", "", {},
         [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 1 || !std::holds_alternative<int32_t>(args[0]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(ErrorCategory::InvalidArgument, 0, "SetBrightness expects one int32"));
             auto res = setBrightness(std::get<int32_t>(args[0]));
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(std::vector<smithos::ipc::DBusValue>{});
         }},
        {"GetBrightness", "", "i",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getBrightness();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({std::to_string(res.value())});
         }},
        {"GetPowerProfiles", "", "as", {},
         [this](const std::vector<smithos::ipc::DBusValue>&) -> Result<std::vector<smithos::ipc::DBusValue>> {
             auto res = getPowerProfiles();
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>({smithos::ipc::DBusValue{res.value()}});
         }},
        {"SetPowerProfile", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "SetPowerProfile expects one profile name"));
             auto res = setPowerProfile(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
    };

    std::vector<DBusSignalInfo> signals = {
        {"BatteryLow", "i"},
        {"BatteryCritical", "i"},
        {"PowerSourceChanged", "s"},
        {"BrightnessChanged", "i"},
        {"PowerProfileChanged", "s"},
        {"SuspendRequested", ""},
        {"ShutdownRequested", ""},
    };

    return dbus().registerObject(dbusPath(), dbusInterface(), methods, signals);
}

Result<void> PowerManager::unregisterMethods() {
    return dbus().unregisterObject(dbusPath());
}

Result<std::string> PowerManager::getBatteryInfo() {
    return impl_->getBatteryInfo();
}

Result<int> PowerManager::getBatteryPercent() {
    return impl_->getBatteryPercent();
}

Result<std::string> PowerManager::getBatteryState() {
    return impl_->getBatteryState();
}

Result<int> PowerManager::getTimeRemaining() {
    return impl_->getTimeRemaining();
}

Result<bool> PowerManager::isOnBattery() {
    return impl_->isOnBattery();
}

Result<void> PowerManager::suspend() {
    if (!isApprovedMutation("power.suspend")) return Result<void>(directMutationDenied("power.suspend"));
    return impl_->suspend();
}

Result<void> PowerManager::hibernate() {
    if (!isApprovedMutation("power.hibernate")) return Result<void>(directMutationDenied("power.hibernate"));
    return impl_->hibernate();
}

Result<void> PowerManager::requestShutdown() {
    if (!isApprovedMutation("power.shutdown")) return Result<void>(directMutationDenied("power.shutdown"));
    return impl_->shutdown();
}

Result<void> PowerManager::reboot() {
    if (!isApprovedMutation("power.reboot")) return Result<void>(directMutationDenied("power.reboot"));
    return impl_->reboot();
}

Result<void> PowerManager::setBrightness(int percent) {
    if (!isApprovedMutation("power.brightness")) return Result<void>(directMutationDenied("power.brightness"));
    return impl_->setBrightness(percent);
}

Result<int> PowerManager::getBrightness() {
    return impl_->getBrightness();
}

Result<std::vector<std::string>> PowerManager::getPowerProfiles() {
    return impl_->getPowerProfiles();
}

Result<void> PowerManager::setPowerProfile(const std::string& profile) {
    if (!isApprovedMutation("power.profile")) return Result<void>(directMutationDenied("power.profile"));
    return impl_->setPowerProfile(profile);
}

PowerManager::~PowerManager() = default;

}
