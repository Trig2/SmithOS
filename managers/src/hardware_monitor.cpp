#include "smithos/managers/hardware_monitor.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"

#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <filesystem>
#include <cstring>
#include <unistd.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <charconv>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <limits>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::HardwareInfo;
using smithos::system::NetworkInfo;
using smithos::system::PowerInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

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

static bool parseUptimeSeconds(const std::string& raw, double& value) {
    const char* begin = raw.c_str();
    char* end = nullptr;
    errno = 0;
    value = std::strtod(begin, &end);
    return errno == 0 && end != begin && std::isfinite(value) &&
           value >= 0.0 && (*end == ' ' || *end == '\t' ||
           *end == '\n' || *end == '\r' || *end == '\0');
}

static Result<std::vector<std::filesystem::directory_entry>> listDirectoryEntries(
    const std::string& path) {
    constexpr std::size_t maximumEntries = 4096;
    std::vector<std::filesystem::directory_entry> entries;
    std::error_code error;
    std::filesystem::directory_iterator it(path, error);
    const std::filesystem::directory_iterator end;
    if (error) {
        return Result<std::vector<std::filesystem::directory_entry>>(SmithError(
            ErrorCategory::Io, error.value(),
            "failed to enumerate " + path + ": " + error.message()));
    }
    while (it != end) {
        if (entries.size() >= maximumEntries) {
            return Result<std::vector<std::filesystem::directory_entry>>(SmithError(
                ErrorCategory::InvalidArgument, E2BIG,
                "hardware sysfs directory exceeds the 4096-entry limit: " + path));
        }
        entries.push_back(*it);
        it.increment(error);
        if (error) {
            return Result<std::vector<std::filesystem::directory_entry>>(SmithError(
                ErrorCategory::Io, error.value(),
                "failed while enumerating " + path + ": " + error.message()));
        }
    }
    return Result<std::vector<std::filesystem::directory_entry>>(std::move(entries));
}

static bool validInterfaceName(const char* name) {
    if (!name) return false;
    const std::size_t length = std::strlen(name);
    if (length == 0 || length >= IFNAMSIZ) return false;
    for (std::size_t i = 0; i < length; ++i) {
        const unsigned char ch = static_cast<unsigned char>(name[i]);
        if (!((ch >= 'a' && ch <= 'z') ||
              (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') ||
              ch == '_' || ch == '-' || ch == '.')) {
            return false;
        }
    }
    return true;
}

static std::string readFile(const std::string& path) {
    // procfs and sysfs expose kernel-generated data. Bound every read so an
    // unexpected or substituted source cannot cause unbounded memory growth.
    constexpr std::size_t kMaximumReadBytes = 1024 * 1024;
    std::ifstream file(path, std::ios::in | std::ios::binary);
    if (!file) return "";

    std::string content(kMaximumReadBytes + 1, '\0');
    file.read(content.data(), static_cast<std::streamsize>(content.size()));
    const std::streamsize bytesRead = file.gcount();
    if (file.bad() || bytesRead < 0 ||
        static_cast<std::size_t>(bytesRead) > kMaximumReadBytes) {
        return "";
    }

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

class HardwareMonitor::HardwareCapabilityImpl {
public:
    Result<HardwareInfo> getHardwareInfo() {
        HardwareInfo info;

        std::string cpuinfo = readFile("/proc/cpuinfo");
        for (const auto& line : split(cpuinfo, '\n')) {
            if (line.rfind("model name", 0) == 0) {
                size_t colon = line.find(':');
                if (colon != std::string::npos) {
                    info.cpuModel = line.substr(colon + 1);
                    break;
                }
            }
        }
        if (info.cpuModel.empty()) info.cpuModel = "Unknown";

        int cores = sysconf(_SC_NPROCESSORS_ONLN);
        info.cpuCores = cores > 0 ? cores : 1;

        struct sysinfo si;
        if (sysinfo(&si) == 0) {
            const uint64_t unit = static_cast<uint64_t>(si.mem_unit);
            const uint64_t total = static_cast<uint64_t>(si.totalram);
            const uint64_t free = static_cast<uint64_t>(si.freeram);
            if (unit != 0 &&
                total <= std::numeric_limits<uint64_t>::max() / unit &&
                free <= std::numeric_limits<uint64_t>::max() / unit) {
                info.totalMemory = total * unit;
                info.availableMemory = free * unit;
            }
        }

        auto blockEntries = listDirectoryEntries("/sys/block");
        if (!blockEntries.ok()) return Result<HardwareInfo>(blockEntries.error());
        for (const auto& entry : blockEntries.value()) {
            std::string name = entry.path().filename().string();
            if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0) continue;

            std::string sizeStr = readFile("/sys/block/" + name + "/size");
            if (!sizeStr.empty()) {
                uint64_t sectors = 0;
                if (parseInteger(sizeStr, sectors) &&
                    sectors <= std::numeric_limits<uint64_t>::max() / 512) {
                    info.storageDevices.emplace_back(name, sectors * 512);
                }
            }
        }

        std::string gpuInfo = readFile("/proc/driver/nvidia/version");
        if (gpuInfo.empty()) {
            auto drmEntries = listDirectoryEntries("/sys/class/drm");
            if (!drmEntries.ok()) return Result<HardwareInfo>(drmEntries.error());
            for (const auto& entry : drmEntries.value()) {
                std::string name = entry.path().filename().string();
                if (name.rfind("card", 0) == 0) {
                    gpuInfo += name + " ";
                }
            }
        }
        info.gpuInfo = gpuInfo.empty() ? "Unknown" : gpuInfo;

        return Result<HardwareInfo>(std::move(info));
    }

    Result<std::vector<NetworkInfo>> getNetworkInfo() {
        std::vector<NetworkInfo> result;

        struct ifaddrs* ifaddr;
        if (getifaddrs(&ifaddr) != 0) {
            return Result<std::vector<NetworkInfo>>(SmithError::fromErrno(errno));
        }

        for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || !validInterfaceName(ifa->ifa_name)) continue;
            if (ifa->ifa_addr->sa_family != AF_INET && ifa->ifa_addr->sa_family != AF_INET6) continue;

            NetworkInfo info;
            info.interface = ifa->ifa_name;
            info.isUp = (ifa->ifa_flags & IFF_UP) != 0;

            char ip[INET6_ADDRSTRLEN] = {};
            const void* address = nullptr;
            int addressFamily = ifa->ifa_addr->sa_family;
            if (addressFamily == AF_INET) {
                const auto* sa = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
                address = &sa->sin_addr;
            } else {
                const auto* sa = reinterpret_cast<const struct sockaddr_in6*>(ifa->ifa_addr);
                address = &sa->sin6_addr;
            }
            if (!inet_ntop(addressFamily, address, ip, sizeof(ip))) continue;
            info.ipAddress = ip;

            std::string macPath = "/sys/class/net/" + info.interface + "/address";
            info.macAddress = readFile(macPath);
            if (!info.macAddress.empty() && info.macAddress.back() == '\n') {
                info.macAddress.pop_back();
            }

            std::string rxPath = "/sys/class/net/" + info.interface + "/statistics/rx_bytes";
            std::string txPath = "/sys/class/net/" + info.interface + "/statistics/tx_bytes";
            std::string rxStr = readFile(rxPath);
            std::string txStr = readFile(txPath);
            uint64_t rxBytes = 0;
            uint64_t txBytes = 0;
            info.rxBytes = parseInteger(rxStr, rxBytes) ? rxBytes : 0;
            info.txBytes = parseInteger(txStr, txBytes) ? txBytes : 0;

            result.push_back(std::move(info));
        }

        freeifaddrs(ifaddr);
        return Result<std::vector<NetworkInfo>>(std::move(result));
    }

    Result<PowerInfo> getPowerInfo() {
        PowerInfo info;
        info.onBattery = false;
        info.batteryPercent = 100;
        info.batteryState = "unknown";
        info.timeRemainingMinutes = -1;

        auto supplyEntries = listDirectoryEntries("/sys/class/power_supply");
        if (!supplyEntries.ok()) return Result<PowerInfo>(supplyEntries.error());
        for (const auto& entry : supplyEntries.value()) {
            std::string name = entry.path().filename().string();
            std::string type = readFile(entry.path() / "type");
            if (!type.empty() && type.back() == '\n') type.pop_back();

            if (type == "Battery") {
                info.onBattery = true;
                std::string capacityStr = readFile(entry.path() / "capacity");
                int capacity = 0;
                if (parseInteger(capacityStr, capacity) &&
                    capacity >= 0 && capacity <= 100) {
                    info.batteryPercent = capacity;
                }
                std::string status = readFile(entry.path() / "status");
                if (!status.empty() && status.back() == '\n') status.pop_back();
                info.batteryState = status;

                std::string energyNow = readFile(entry.path() / "energy_now");
                std::string powerNow = readFile(entry.path() / "power_now");
                if (!energyNow.empty() && !powerNow.empty()) {
                    uint64_t energy = 0;
                    uint64_t power = 0;
                    if (parseInteger(energyNow, energy) &&
                        parseInteger(powerNow, power) && power > 0) {
                        const long double minutes =
                            (static_cast<long double>(energy) * 60.0L) /
                            static_cast<long double>(power);
                        if (minutes >= 0.0L &&
                            minutes <= static_cast<long double>(std::numeric_limits<int>::max())) {
                            info.timeRemainingMinutes = static_cast<int>(minutes);
                        }
                    }
                }
                break;
            }
        }

        if (!info.onBattery) {
            info.batteryState = "charging";
        }

        return Result<PowerInfo>(std::move(info));
    }

    Result<std::string> getSystemUptime() {
        std::string uptimeStr = readFile("/proc/uptime");
        if (uptimeStr.empty()) {
            return Result<std::string>(SmithError(ErrorCategory::Io, 0, "failed to read uptime"));
        }
        double uptime = 0.0;
        if (!parseUptimeSeconds(uptimeStr, uptime) ||
            uptime / 86400.0 > static_cast<double>(std::numeric_limits<int>::max())) {
            return Result<std::string>(SmithError(ErrorCategory::Io, 0,
                "system uptime contains an invalid or out-of-range value"));
        }
        const int days = static_cast<int>(uptime / 86400.0);
        const int hours = static_cast<int>(std::fmod(uptime, 86400.0) / 3600.0);
        const int minutes = static_cast<int>(std::fmod(uptime, 3600.0) / 60.0);

        std::stringstream ss;
        if (days > 0) ss << days << "d ";
        if (hours > 0 || days > 0) ss << hours << "h ";
        ss << minutes << "m";
        return Result<std::string>(ss.str());
    }

    Result<std::vector<std::string>> getTemperatureSensors() {
        std::vector<std::string> sensors;
        auto thermalEntries = listDirectoryEntries("/sys/class/thermal");
        if (!thermalEntries.ok())
            return Result<std::vector<std::string>>(thermalEntries.error());
        for (const auto& entry : thermalEntries.value()) {
            std::string name = entry.path().filename().string();
            if (name.rfind("thermal_zone", 0) == 0) {
                std::string tempStr = readFile(entry.path() / "temp");
                std::string typeStr = readFile(entry.path() / "type");
                if (!tempStr.empty() && !typeStr.empty()) {
                    long rawTemperature = 0;
                    if (!parseInteger(tempStr, rawTemperature)) continue;
                    const long temp = rawTemperature / 1000;
                    if (!typeStr.empty() && typeStr.back() == '\n') typeStr.pop_back();
                    sensors.push_back(name + " (" + typeStr + "): " + std::to_string(temp) + "°C");
                }
            }
        }
        return Result<std::vector<std::string>>(std::move(sensors));
    }

    Result<std::string> getCpuInfo() {
        std::string cpuinfo = readFile("/proc/cpuinfo");
        std::string result;
        for (const auto& line : split(cpuinfo, '\n')) {
            if (line.rfind("model name", 0) == 0 ||
                line.rfind("cpu MHz", 0) == 0 ||
                line.rfind("cache size", 0) == 0 ||
                line.rfind("cpu cores", 0) == 0 ||
                line.rfind("siblings", 0) == 0) {
                result += line + "\n";
            }
        }
        return Result<std::string>(result.empty() ? "Unknown" : result);
    }

    Result<std::string> getMemoryInfo() {
        std::string meminfo = readFile("/proc/meminfo");
        return Result<std::string>(meminfo.empty() ? "Unknown" : meminfo);
    }

    Result<std::string> getDiskInfo() {
        std::string result;
        auto blockEntries = listDirectoryEntries("/sys/block");
        if (!blockEntries.ok()) return Result<std::string>(blockEntries.error());
        for (const auto& entry : blockEntries.value()) {
            std::string name = entry.path().filename().string();
            if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0) continue;

            std::string sizeStr = readFile("/sys/block/" + name + "/size");
            std::string modelStr = readFile("/sys/block/" + name + "/device/model");
            if (!sizeStr.empty()) {
                uint64_t sectors = 0;
                if (!parseInteger(sizeStr, sectors) ||
                    sectors > std::numeric_limits<uint64_t>::max() / 512) continue;
                const uint64_t bytes = sectors * 512;
                const double gb = static_cast<double>(bytes) /
                    (1024.0 * 1024.0 * 1024.0);
                result += name + ": " + std::to_string(gb) + " GB";
                if (!modelStr.empty()) {
                    if (!modelStr.empty() && modelStr.back() == '\n') modelStr.pop_back();
                    result += " (" + modelStr + ")";
                }
                result += "\n";
            }
        }
        return Result<std::string>(result.empty() ? "Unknown" : result);
    }
};

HardwareMonitor::HardwareMonitor()
    : ManagerService("hardware", "org.smithos.HardwareMonitor", "/org/smithos/HardwareMonitor"),
      impl_(std::make_unique<HardwareCapabilityImpl>()) {}

Result<void> HardwareMonitor::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"GetHardwareInfo", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getHardwareInfo();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value().cpuModel});
         }},
        {"GetNetworkInfo", "", "as",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getNetworkInfo();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             std::vector<std::string> out;
             for (const auto& n : res.value()) out.push_back(n.interface + ":" + n.ipAddress);
             return Result<std::vector<std::string>>(std::move(out));
         }},
        {"GetPowerInfo", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getPowerInfo();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({std::to_string(res.value().batteryPercent) + "%"});
         }},
        {"GetSystemUptime", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getSystemUptime();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
        {"GetTemperatureSensors", "", "as",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             return getTemperatureSensors();
         }},
        {"GetCpuInfo", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getCpuInfo();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
        {"GetMemoryInfo", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getMemoryInfo();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
        {"GetDiskInfo", "", "s",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = getDiskInfo();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
    };

    std::vector<DBusSignalInfo> signals = {
        {"BatteryLow", "i"},
        {"TemperatureHigh", "si"},
        {"NetworkChanged", "s"},
        {"PowerStateChanged", "s"},
    };

    return dbus().registerObject(dbusPath(), dbusInterface(), methods, signals);
}

Result<void> HardwareMonitor::unregisterMethods() {
    return dbus().unregisterObject(dbusPath());
}

Result<HardwareInfo> HardwareMonitor::getHardwareInfo() {
    return impl_->getHardwareInfo();
}

Result<std::vector<NetworkInfo>> HardwareMonitor::getNetworkInfo() {
    return impl_->getNetworkInfo();
}

Result<PowerInfo> HardwareMonitor::getPowerInfo() {
    return impl_->getPowerInfo();
}

Result<std::string> HardwareMonitor::getSystemUptime() {
    return impl_->getSystemUptime();
}

Result<std::vector<std::string>> HardwareMonitor::getTemperatureSensors() {
    return impl_->getTemperatureSensors();
}

Result<std::string> HardwareMonitor::getCpuInfo() {
    return impl_->getCpuInfo();
}

Result<std::string> HardwareMonitor::getMemoryInfo() {
    return impl_->getMemoryInfo();
}

Result<std::string> HardwareMonitor::getDiskInfo() {
    return impl_->getDiskInfo();
}

HardwareMonitor::~HardwareMonitor() = default;

}
