#include "smithos/system/filesystem_capability.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <pwd.h>
#include <grp.h>
#include <cstring>

namespace smithos::system {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

namespace fs = std::filesystem;

static FileInfo makeFileInfo(const fs::directory_entry& entry) {
    FileInfo info;
    info.path = entry.path().string();
    info.name = entry.path().filename().string();
    info.isDirectory = entry.is_directory();
    info.size = entry.is_regular_file() ? entry.file_size() : 0;

    auto ftime = entry.last_write_time();
    auto sctp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
        ftime - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
    info.modifiedTime = std::chrono::system_clock::to_time_t(sctp);

    struct stat st;
    if (stat(entry.path().c_str(), &st) == 0) {
        char perm[11] = {0};
        perm[0] = S_ISDIR(st.st_mode) ? 'd' : '-';
        perm[1] = (st.st_mode & S_IRUSR) ? 'r' : '-';
        perm[2] = (st.st_mode & S_IWUSR) ? 'w' : '-';
        perm[3] = (st.st_mode & S_IXUSR) ? 'x' : '-';
        perm[4] = (st.st_mode & S_IRGRP) ? 'r' : '-';
        perm[5] = (st.st_mode & S_IWGRP) ? 'w' : '-';
        perm[6] = (st.st_mode & S_IXGRP) ? 'x' : '-';
        perm[7] = (st.st_mode & S_IROTH) ? 'r' : '-';
        perm[8] = (st.st_mode & S_IWOTH) ? 'w' : '-';
        perm[9] = (st.st_mode & S_IXOTH) ? 'x' : '-';
        info.permissions = perm;

        struct passwd* pw = getpwuid(st.st_uid);
        info.owner = pw ? pw->pw_name : std::to_string(st.st_uid);

        struct group* gr = getgrgid(st.st_gid);
        info.group = gr ? gr->gr_name : std::to_string(st.st_gid);
    }

    return info;
}

Result<std::vector<FileInfo>> FileSystemCapability::listDirectory(const std::string& path) {
    std::vector<FileInfo> result;
    try {
        if (!fs::exists(path)) {
            return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::NotFound, 0,
                "path does not exist: " + path));
        }
        if (!fs::is_directory(path)) {
            return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::InvalidArgument, 0,
                "path is not a directory: " + path));
        }

        for (const auto& entry : fs::directory_iterator(path)) {
            result.push_back(makeFileInfo(entry));
        }
        return Result<std::vector<FileInfo>>(std::move(result));
    } catch (const fs::filesystem_error& ex) {
        return Result<std::vector<FileInfo>>(SmithError::fromErrno(ex.code().value()));
    } catch (const std::exception& ex) {
        return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<FileInfo> FileSystemCapability::getFileInfo(const std::string& path) {
    try {
        if (!fs::exists(path)) {
            return Result<FileInfo>(SmithError(ErrorCategory::NotFound, 0,
                "path does not exist: " + path));
        }
        fs::directory_entry entry(path);
        return Result<FileInfo>(makeFileInfo(entry));
    } catch (const fs::filesystem_error& ex) {
        return Result<FileInfo>(SmithError::fromErrno(ex.code().value()));
    } catch (const std::exception& ex) {
        return Result<FileInfo>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<std::vector<FileInfo>> FileSystemCapability::searchFiles(const std::string& pattern, const std::string& rootPath) {
    std::vector<FileInfo> result;
    try {
        if (!fs::exists(rootPath) || !fs::is_directory(rootPath)) {
            return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid root path: " + rootPath));
        }

        for (const auto& entry : fs::recursive_directory_iterator(rootPath)) {
            if (entry.path().filename().string().find(pattern) != std::string::npos) {
                result.push_back(makeFileInfo(entry));
            }
        }
        return Result<std::vector<FileInfo>>(std::move(result));
    } catch (const fs::filesystem_error& ex) {
        return Result<std::vector<FileInfo>>(SmithError::fromErrno(ex.code().value()));
    } catch (const std::exception& ex) {
        return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<void> FileSystemCapability::copyFile(const std::string& src, const std::string& dst) {
    try {
        fs::copy(src, dst, fs::copy_options::recursive | fs::copy_options::overwrite_existing);
        return Result<void>(SmithError::Ok());
    } catch (const fs::filesystem_error& ex) {
        return Result<void>(SmithError::fromErrno(ex.code().value()));
    } catch (const std::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<void> FileSystemCapability::moveFile(const std::string& src, const std::string& dst) {
    try {
        fs::rename(src, dst);
        return Result<void>(SmithError::Ok());
    } catch (const fs::filesystem_error& ex) {
        return Result<void>(SmithError::fromErrno(ex.code().value()));
    } catch (const std::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<void> FileSystemCapability::deleteFile(const std::string& path, bool recursive) {
    try {
        if (!fs::exists(path)) {
            return Result<void>(SmithError(ErrorCategory::NotFound, 0,
                "path does not exist: " + path));
        }
        if (recursive) {
            fs::remove_all(path);
        } else {
            if (!fs::remove(path)) {
                return Result<void>(SmithError(ErrorCategory::Io, 0,
                    "failed to remove: " + path));
            }
        }
        return Result<void>(SmithError::Ok());
    } catch (const fs::filesystem_error& ex) {
        return Result<void>(SmithError::fromErrno(ex.code().value()));
    } catch (const std::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<void> FileSystemCapability::createDirectory(const std::string& path) {
    try {
        if (fs::exists(path)) {
            if (!fs::is_directory(path)) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "path exists but is not a directory: " + path));
            }
            return Result<void>(SmithError::Ok());
        }
        fs::create_directories(path);
        return Result<void>(SmithError::Ok());
    } catch (const fs::filesystem_error& ex) {
        return Result<void>(SmithError::fromErrno(ex.code().value()));
    } catch (const std::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<std::string> FileSystemCapability::readFile(const std::string& path) {
    try {
        std::ifstream file(path);
        if (!file.is_open()) {
            return Result<std::string>(SmithError::fromErrno(errno));
        }
        std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        return Result<std::string>(std::move(content));
    } catch (const std::exception& ex) {
        return Result<std::string>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

Result<void> FileSystemCapability::writeFile(const std::string& path, const std::string& content) {
    try {
        std::ofstream file(path);
        if (!file.is_open()) {
            return Result<void>(SmithError::fromErrno(errno));
        }
        file << content;
        return Result<void>(SmithError::Ok());
    } catch (const std::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::Io, 0, ex.what()));
    }
}

}
