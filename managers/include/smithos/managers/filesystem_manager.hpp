#pragma once

#include <string>
#include <vector>
#include <map>
#include <atomic>
#include <mutex>
#include <thread>

#include "smithos/managers/manager_service.hpp"
#include "smithos/system/capabilities.hpp"
#include "smithos/core/error.hpp"
#include "smithos/ipc/dbus.hpp"

namespace smithos::managers {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::FileInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

class FilesystemManager : public ManagerService {
public:
    FilesystemManager();
    ~FilesystemManager() override;

    FilesystemManager(const FilesystemManager&) = delete;
    FilesystemManager& operator=(const FilesystemManager&) = delete;

    Result<void> registerMethods() override;
    Result<void> registerSecurityOperations() override;
    Result<void> unregisterMethods() override;

    Result<std::vector<FileInfo>> listDirectory(const std::string& path);
    Result<FileInfo> getFileInfo(const std::string& path);
    Result<std::vector<FileInfo>> searchFiles(const std::string& pattern, const std::string& rootPath);
    Result<void> copyFile(const std::string& src, const std::string& dst);
    Result<void> moveFile(const std::string& src, const std::string& dst);
    Result<void> deleteFile(const std::string& path, bool recursive);
    Result<void> createDirectory(const std::string& path);
    Result<std::string> readFile(const std::string& path);
    Result<void> writeFile(const std::string& path, const std::string& content);

    Result<void> watchDirectory(const std::string& path);
    Result<void> unwatchDirectory(const std::string& path);

private:
    class FileSystemCapabilityImpl;
    struct DirectoryWatch {
        int descriptor = -1;
        // Empty only for trusted in-process watches with no D-Bus subscriber.
        std::string owner;
    };
    Result<void> watchDirectoryForOwner(const std::string& path, const std::string& owner);
    Result<void> unwatchDirectoryForOwner(const std::string& path, const std::string& owner);
    std::unique_ptr<FileSystemCapabilityImpl> impl_;
    std::map<std::string, DirectoryWatch> watchDescriptors_;
    int watchFd_ = -1;
    std::atomic<bool> watchRunning_{false};
    std::thread watchThread_;
    std::mutex watchMutex_;
};

}
