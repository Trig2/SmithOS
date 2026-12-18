#pragma once

#include "smithos/system/capabilities.hpp"

namespace smithos::system {

class FileSystemCapability : public IFileSystemCapability {
public:
    Result<std::vector<FileInfo>> listDirectory(const std::string& path) override;
    Result<FileInfo> getFileInfo(const std::string& path) override;
    Result<std::vector<FileInfo>> searchFiles(const std::string& pattern, const std::string& rootPath) override;
    Result<void> copyFile(const std::string& src, const std::string& dst) override;
    Result<void> moveFile(const std::string& src, const std::string& dst) override;
    Result<void> deleteFile(const std::string& path, bool recursive) override;
    Result<void> createDirectory(const std::string& path) override;
    Result<std::string> readFile(const std::string& path) override;
    Result<void> writeFile(const std::string& path, const std::string& content) override;
};

}
