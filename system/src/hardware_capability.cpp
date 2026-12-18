#include "smithos/system/hardware_capability.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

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
#include <linux/rtnetlink.h>

namespace smithos::system {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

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

Result<HardwareInfo> HardwareCapability::getHardwareInfo() {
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
        info.totalMemory = si.totalram * si.mem_unit;
        info.availableMemory = si.freeram * si.mem_unit;
    }

    for (const auto& entry : std::filesystem::directory_iterator("/sys/block")) {
        std::string name = entry.path().filename().string();
        if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0) continue;

        std::string sizeStr = readFile("/sys/block/" + name + "/size");
        if (!sizeStr.empty()) {
            uint64_t sectors = std::stoull(sizeStr);
            uint64_t bytes = sectors * 512;
            info.storageDevices.emplace_back(name, bytes);
        }
    }

    std::string gpuInfo = readFile("/proc/driver/nvidia/version");
    if (gpuInfo.empty()) {
        for (const auto& entry : std::filesystem::directory_iterator("/sys/class/drm")) {
            std::string name = entry.path().filename().string();
            if (name.rfind("card", 0) == 0) {
                gpuInfo += name + " ";
            }
        }
    }
    info.gpuInfo = gpuInfo.empty() ? "Unknown" : gpuInfo;

    return Result<HardwareInfo>(std::move(info));
}

Result<std::vector<NetworkInfo>> HardwareCapability::getNetworkInfo() {
    std::vector<NetworkInfo> result;

    struct ifaddrs* ifaddr;
    if (getifaddrs(&ifaddr) != 0) {
        return Result<std::vector<NetworkInfo>>(SmithError::fromErrno(errno));
    }

    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET && ifa->ifa_addr->sa_family != AF_INET6) continue;

        NetworkInfo info;
        info.interface = ifa->ifa_name;
        info.isUp = (ifa->ifa_flags & IFF_UP) != 0;

        char ip[INET6_ADDRSTRLEN];
        if (ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in* sa = (struct sockaddr_in*)ifa->ifa_addr;
            inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
        } else {
            struct sockaddr_in6* sa = (struct sockaddr_in6*)ifa->ifa_addr;
            inet_ntop(AF_INET6, &sa->sin6_addr, ip, sizeof(ip));
        }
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
        info.rxBytes = rxStr.empty() ? 0 : std::stoull(rxStr);
        info.txBytes = txStr.empty() ? 0 : std::stoull(txStr);

        result.push_back(std::move(info));
    }

    freeifaddrs(ifaddr);
    return Result<std::vector<NetworkInfo>>(std::move(result));
}

Result<PowerInfo> HardwareCapability::getPowerInfo() {
    PowerInfo info;
    info.onBattery = false;
    info.batteryPercent = 100;
    info.batteryState = "unknown";
    info.timeRemainingMinutes = -1;

    for (const auto& entry : std::filesystem::directory_iterator("/sys/class/power_supply")) {
        std::string name = entry.path().filename().string();
        std::string type = readFile(entry.path() / "type");
        if (!type.empty() && type.back() == '\n') type.pop_back();

        if (type == "Battery") {
            info.onBattery = true;
            std::string capacityStr = readFile(entry.path() / "capacity");
            if (!capacityStr.empty()) {
                info.batteryPercent = std::stoi(capacityStr);
            }
            std::string status = readFile(entry.path() / "status");
            if (!status.empty() && status.back() == '\n') status.pop_back();
            info.batteryState = status;

            std::string energyNow = readFile(entry.path() / "energy_now");
            std::string powerNow = readFile(entry.path() / "power_now");
            if (!energyNow.empty() && !powerNow.empty()) {
                uint64_t energy = std::stoull(energyNow);
                uint64_t power = std::stoull(powerNow);
                if (power > 0) {
                    info.timeRemainingMinutes = (int)(energy * 60 / power);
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

Result<std::string> HardwareCapability::getSystemUptime() {
    std::string uptimeStr = readFile("/proc/uptime");
    if (uptimeStr.empty()) {
        return Result<std::string>(SmithError(ErrorCategory::Io, 0, "failed to read uptime"));
    }
    double uptime = std::stod(uptimeStr);
    int days = (int)(uptime / 86400);
    int hours = (int)((uptime - days * 86400) / 3600);
    int minutes = (int)((uptime - days * 86400 - hours * 3600) / 60);

    std::stringstream ss;
    if (days > 0) ss << days << "d ";
    if (hours > 0 || days > 0) ss << hours << "h ";
    ss << minutes << "m";
    return Result<std::string>(ss.str());
}

}
