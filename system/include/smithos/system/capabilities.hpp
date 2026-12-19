#pragma once

#include <string>
#include <vector>
#include <filesystem>

#include "smithos/core/error.hpp"

namespace smithos::system {

using smithos::core::Result;
using smithos::core::SmithError;

enum class OperationClass {
    ReadOnly,
    Reversible,
    Sensitive,
    Destructive,
    Privileged
};

struct FileInfo {
    std::string path;
    std::string name;
    bool isDirectory;
    uintmax_t size;
    std::time_t modifiedTime;
    std::string permissions;
    std::string owner;
    std::string group;
};

struct ProcessInfo {
    int pid;
    std::string name;
    std::string user;
    double cpuPercent;
    uint64_t memoryBytes;
    std::string state;
    std::time_t startTime;
    std::vector<std::string> cmdline;
};

struct ApplicationInfo {
    std::string id;
    std::string name;
    std::string exec;
    std::string icon;
    std::vector<std::string> categories;
    bool terminal;
    std::string description;
    // Absolute source desktop-entry path; never contains executable command text.
    std::string desktopFilePath;
};

struct ServiceInfo {
    std::string name;
    std::string displayName;
    std::string description;
    std::string state;
    std::string subState;
    bool enabled;
};

struct HardwareInfo {
    std::string cpuModel;
    uint32_t cpuCores;
    uint64_t totalMemory;
    uint64_t availableMemory;
    std::vector<std::pair<std::string, uint64_t>> storageDevices;
    std::string gpuInfo;
};

struct NetworkInfo {
    std::string interface;
    std::string ipAddress;
    std::string macAddress;
    bool isUp;
    uint64_t rxBytes;
    uint64_t txBytes;
};

struct PowerInfo {
    bool onBattery;
    int batteryPercent;
    std::string batteryState;
    int timeRemainingMinutes;
};

class IFileSystemCapability {
public:
    virtual ~IFileSystemCapability() = default;
    virtual Result<std::vector<FileInfo>> listDirectory(const std::string& path) = 0;
    virtual Result<FileInfo> getFileInfo(const std::string& path) = 0;
    virtual Result<std::vector<FileInfo>> searchFiles(const std::string& pattern, const std::string& rootPath) = 0;
    virtual Result<void> copyFile(const std::string& src, const std::string& dst) = 0;
    virtual Result<void> moveFile(const std::string& src, const std::string& dst) = 0;
    virtual Result<void> deleteFile(const std::string& path, bool recursive) = 0;
    virtual Result<void> createDirectory(const std::string& path) = 0;
    virtual Result<std::string> readFile(const std::string& path) = 0;
    virtual Result<void> writeFile(const std::string& path, const std::string& content) = 0;
};

class IProcessCapability {
public:
    virtual ~IProcessCapability() = default;
    virtual Result<std::vector<ProcessInfo>> listProcesses() = 0;
    virtual Result<ProcessInfo> getProcessInfo(int pid) = 0;
    virtual Result<int> startProcess(const std::string& command, const std::vector<std::string>& args) = 0;
    virtual Result<void> terminateProcess(int pid, int signal = 15) = 0;
    virtual Result<void> killProcess(int pid) = 0;
};

class IApplicationCapability {
public:
    virtual ~IApplicationCapability() = default;
    virtual Result<std::vector<ApplicationInfo>> listApplications() = 0;
    virtual Result<ApplicationInfo> getApplicationInfo(const std::string& id) = 0;
    virtual Result<int> launchApplication(const std::string& id) = 0;
    virtual Result<void> terminateApplication(int pid) = 0;
    virtual Result<void> installPackage(const std::string& packageName) = 0;
    virtual Result<void> removePackage(const std::string& packageName) = 0;
};

class IServiceCapability {
public:
    virtual ~IServiceCapability() = default;
    virtual Result<std::vector<ServiceInfo>> listServices() = 0;
    virtual Result<ServiceInfo> getServiceInfo(const std::string& name) = 0;
    virtual Result<void> startService(const std::string& name) = 0;
    virtual Result<void> stopService(const std::string& name) = 0;
    virtual Result<void> restartService(const std::string& name) = 0;
    virtual Result<void> enableService(const std::string& name) = 0;
    virtual Result<void> disableService(const std::string& name) = 0;
    virtual Result<std::string> getServiceLogs(const std::string& name, int lines = 100) = 0;
};

class IHardwareCapability {
public:
    virtual ~IHardwareCapability() = default;
    virtual Result<HardwareInfo> getHardwareInfo() = 0;
    virtual Result<std::vector<NetworkInfo>> getNetworkInfo() = 0;
    virtual Result<PowerInfo> getPowerInfo() = 0;
    virtual Result<std::string> getSystemUptime() = 0;
};

}
