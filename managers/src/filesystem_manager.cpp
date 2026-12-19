#include "smithos/managers/filesystem_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/security_runtime.hpp"

#include <filesystem>
#include <fstream>
#include <sys/inotify.h>
#include <poll.h>
#include <array>
#include <thread>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <pwd.h>
#include <grp.h>
#include <cstring>
#include <cstdio>
#include <fcntl.h>
#include <cerrno>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <sys/random.h>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::FileInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

namespace fs = std::filesystem;

namespace {
int openParentDirectoryNoSymlinks(const std::string& requestedPath, std::string& leaf) {
    if (requestedPath.empty() || requestedPath.size() > 4096) {
        errno = EINVAL;
        return -1;
    }

    const fs::path path(requestedPath);
    leaf = path.filename().string();
    if (leaf.empty() || leaf == "." || leaf == "..") {
        errno = EINVAL;
        return -1;
    }

    const fs::path parent = path.parent_path();
    const bool absolute = path.is_absolute();
    std::string relativeParent = parent.empty() ? "." : parent.string();
    if (absolute) {
        while (!relativeParent.empty() && relativeParent.front() == '/')
            relativeParent.erase(relativeParent.begin());
        if (relativeParent.empty()) relativeParent = ".";
    }

    // Keep a readable directory descriptor: atomic writes fsync the pinned
    // parent after rename so the directory entry is durable. fsync(O_PATH)
    // fails with EBADF even though openat operations on that descriptor work.
    const int root = open(absolute ? "/" : ".",
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) return -1;

#if defined(SYS_openat2)
    struct open_how how{};
    how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
                  (absolute ? RESOLVE_IN_ROOT : RESOLVE_BENEATH);
    const int directory = static_cast<int>(syscall(
        SYS_openat2, root, relativeParent.c_str(), &how, sizeof(how)));
    const int error = errno;
    close(root);
    errno = error;
    return directory;
#else
    close(root);
    errno = ENOTSUP;
    return -1;
#endif
}

int removeEntryAt(int parentFd, const char* name) {
    struct stat initial{};
    if (fstatat(parentFd, name, &initial, AT_SYMLINK_NOFOLLOW) != 0)
        return -1;

    if (!S_ISDIR(initial.st_mode))
        return unlinkat(parentFd, name, 0);

    const int childFd = openat(parentFd, name,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (childFd < 0) return -1;

    struct stat opened{};
    if (fstat(childFd, &opened) != 0) {
        const int error = errno;
        close(childFd);
        errno = error;
        return -1;
    }
    if (opened.st_dev != initial.st_dev || opened.st_ino != initial.st_ino) {
        close(childFd);
        errno = ESTALE;
        return -1;
    }

    const int scanFd = dup(childFd);
    if (scanFd < 0) {
        const int error = errno;
        close(childFd);
        errno = error;
        return -1;
    }
    DIR* directory = fdopendir(scanFd);
    if (!directory) {
        const int error = errno;
        close(scanFd);
        close(childFd);
        errno = error;
        return -1;
    }

    int result = 0;
    errno = 0;
    while (dirent* entry = readdir(directory)) {
        if (std::strcmp(entry->d_name, ".") == 0 ||
            std::strcmp(entry->d_name, "..") == 0)
            continue;
        if (removeEntryAt(childFd, entry->d_name) != 0) {
            result = -1;
            break;
        }
        errno = 0;
    }
    const int scanError = errno;
    closedir(directory);
    if (result == 0 && scanError != 0) {
        result = -1;
        errno = scanError;
    }

    struct stat current{};
    if (result == 0) {
        if (fstatat(parentFd, name, &current, AT_SYMLINK_NOFOLLOW) != 0) {
            result = -1;
        } else if (!S_ISDIR(current.st_mode) ||
                   current.st_dev != opened.st_dev || current.st_ino != opened.st_ino) {
            result = -1;
            errno = ESTALE;
        }
    }

    const int savedError = errno;
    close(childFd);
    if (result != 0) {
        errno = savedError;
        return -1;
    }
    return unlinkat(parentFd, name, AT_REMOVEDIR);
}

}

namespace {
Result<fs::path> validateCallerHomePath(uint32_t uid, const std::string& requestedPath,
                                       bool requireDirectory, bool requireRead) {
    if (requestedPath.empty() || requestedPath.size() > 4096)
        return Result<fs::path>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
            "filesystem path is empty or exceeds 4096 bytes"));

    // The production SmithOS daemon runs with elevated privileges. Checking
    // ownership after canonicalization is not a privilege boundary: a root
    // process can still bypass mode bits, and path components can change
    // between validation and use. Until descriptor-based traversal or a
    // per-user unprivileged filesystem broker is available, only permit this
    // D-Bus path when the manager itself is executing as the authenticated
    // caller. This deliberately disables D-Bus read/list/search/info access
    // from the root system daemon rather than exposing root filesystem access.
    if (geteuid() != static_cast<uid_t>(uid)) {
        return Result<fs::path>(SmithError(ErrorCategory::Permission, EACCES,
            "filesystem read access requires an unprivileged user-session broker; "
            "the privileged system daemon cannot access caller paths directly"));
    }

    struct passwd pwd{};
    struct passwd* entry = nullptr;
    long size = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (size < 1024) size = 16384;
    std::vector<char> buffer(static_cast<std::size_t>(size));
    if (getpwuid_r(static_cast<uid_t>(uid), &pwd, buffer.data(), buffer.size(), &entry) != 0 ||
        !entry || !pwd.pw_dir || !*pwd.pw_dir)
        return Result<fs::path>(SmithError(ErrorCategory::Permission, EACCES,
            "cannot resolve authenticated caller home directory"));
    try {
        const fs::path home = fs::canonical(pwd.pw_dir);
        const fs::path target = fs::canonical(requestedPath);
        auto h = home.begin();
        auto t = target.begin();
        for (; h != home.end() && t != target.end() && *h == *t; ++h, ++t) {}
        if (h != home.end())
            return Result<fs::path>(SmithError(ErrorCategory::Permission, EACCES,
                "filesystem reads are restricted to the authenticated caller's home directory"));
        struct stat metadata{};
        if (lstat(target.c_str(), &metadata) != 0)
            return Result<fs::path>(SmithError::fromErrno(errno));
        if (metadata.st_uid != static_cast<uid_t>(uid))
            return Result<fs::path>(SmithError(ErrorCategory::Permission, EACCES,
                "filesystem access is restricted to caller-owned files and directories"));
        if (requireDirectory && (!S_ISDIR(metadata.st_mode) ||
            (metadata.st_mode & (S_IRUSR | S_IXUSR)) != (S_IRUSR | S_IXUSR)))
            return Result<fs::path>(SmithError(ErrorCategory::Permission, EACCES,
                "caller must own and have read/execute permission on the directory"));
        if (requireRead && (!S_ISREG(metadata.st_mode) || !(metadata.st_mode & S_IRUSR)))
            return Result<fs::path>(SmithError(ErrorCategory::Permission, EACCES,
                "caller must own a readable regular file"));
        return Result<fs::path>(target);
    } catch (const fs::filesystem_error& ex) {
        return Result<fs::path>(SmithError::fromErrno(ex.code().value()));
    }
}
}
class FilesystemManager::FileSystemCapabilityImpl {
public:
    FileInfo makeFileInfo(const fs::directory_entry& entry) {
        FileInfo info;
        info.path = entry.path().string();
        info.name = entry.path().filename().string();

        // Use lstat rather than directory_entry helpers/stat: those follow
        // symlinks and could disclose metadata about an external target.
        struct stat st{};
        if (lstat(entry.path().c_str(), &st) != 0) {
            return info;
        }
        info.isDirectory = S_ISDIR(st.st_mode);
        info.size = S_ISREG(st.st_mode) && st.st_size > 0
            ? static_cast<uint64_t>(st.st_size) : 0;
        info.modifiedTime = st.st_mtime;
        char perm[11] = {0};
        {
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

            struct passwd pwd{};
            struct passwd* pw = nullptr;
            long bufferSize = sysconf(_SC_GETPW_R_SIZE_MAX);
            if (bufferSize < 1024) bufferSize = 16384;
            std::vector<char> passwdBuffer(static_cast<std::size_t>(bufferSize));
            const int lookupResult = getpwuid_r(st.st_uid, &pwd, passwdBuffer.data(),
                                                passwdBuffer.size(), &pw);
            info.owner = (lookupResult == 0 && pw && pwd.pw_name)
                ? pwd.pw_name : std::to_string(st.st_uid);

            struct group groupEntry{};
            struct group* groupResult = nullptr;
            long groupBufferSize = sysconf(_SC_GETGR_R_SIZE_MAX);
            if (groupBufferSize < 1024) groupBufferSize = 16384;
            std::vector<char> groupBuffer(static_cast<std::size_t>(groupBufferSize));
            const int groupLookupResult = getgrgid_r(st.st_gid, &groupEntry,
                groupBuffer.data(), groupBuffer.size(), &groupResult);
            info.group = (groupLookupResult == 0 && groupResult && groupEntry.gr_name)
                ? groupEntry.gr_name : std::to_string(st.st_gid);
        }
        return info;
    }

    Result<std::vector<FileInfo>> listDirectory(const std::string& path, uint32_t requiredOwner = UINT32_MAX) {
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

            constexpr std::size_t maximumDirectoryEntries = 5000;
            std::size_t visitedEntries = 0;
            std::error_code iterationError;
            fs::directory_iterator it(path, iterationError);
            const fs::directory_iterator end;
            if (iterationError)
                return Result<std::vector<FileInfo>>(SmithError::fromErrno(iterationError.value()));
            while (it != end) {
                if (++visitedEntries > maximumDirectoryEntries) {
                    return Result<std::vector<FileInfo>>(SmithError(
                        ErrorCategory::InvalidArgument, E2BIG,
                        "directory contains more than 5000 entries; narrow the requested path"));
                }
                if (requiredOwner != UINT32_MAX) {
                    struct stat entryStat{};
                    if (lstat(it->path().c_str(), &entryStat) != 0 ||
                        entryStat.st_uid != static_cast<uid_t>(requiredOwner)) {
                        it.increment(iterationError);
                        if (iterationError)
                            return Result<std::vector<FileInfo>>(SmithError::fromErrno(iterationError.value()));
                        continue;
                    }
                }
                result.push_back(makeFileInfo(*it));
                it.increment(iterationError);
                if (iterationError)
                    return Result<std::vector<FileInfo>>(SmithError::fromErrno(iterationError.value()));
            }
            return Result<std::vector<FileInfo>>(std::move(result));
        } catch (const fs::filesystem_error& ex) {
            return Result<std::vector<FileInfo>>(SmithError::fromErrno(ex.code().value()));
        } catch (const std::exception& ex) {
            return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::Io, 0, ex.what()));
        }
    }

    Result<FileInfo> getFileInfo(const std::string& path) {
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

    Result<std::vector<FileInfo>> searchFiles(const std::string& pattern, const std::string& rootPath,
                                              uint32_t requiredOwner = UINT32_MAX) {
        std::vector<FileInfo> result;
        try {
            constexpr std::size_t maximumVisitedEntries = 100000;
            constexpr std::size_t maximumSearchResults = 5000;
            if (pattern.size() > 256 || rootPath.empty() || rootPath.size() > 4096) {
                return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "search pattern or root path exceeds its allowed length"));
            }
            if (!fs::exists(rootPath) || !fs::is_directory(rootPath)) {
                return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "invalid root path: " + rootPath));
            }

            std::size_t visited = 0;
            std::error_code iterationError;
            fs::recursive_directory_iterator it(rootPath, fs::directory_options::none,
                                                 iterationError);
            const fs::recursive_directory_iterator end;
            if (iterationError)
                return Result<std::vector<FileInfo>>(SmithError::fromErrno(iterationError.value()));
            while (it != end) {
                if (++visited > maximumVisitedEntries) {
                    return Result<std::vector<FileInfo>>(SmithError(
                        ErrorCategory::InvalidArgument, E2BIG,
                        "search traversal exceeded the 100000-entry limit; narrow the search root"));
                }
                struct stat entryStat{};
                const bool haveStat = lstat(it->path().c_str(), &entryStat) == 0;
                if (requiredOwner != UINT32_MAX) {
                    if (!haveStat || entryStat.st_uid != static_cast<uid_t>(requiredOwner)) {
                        if (haveStat && S_ISDIR(entryStat.st_mode))
                            it.disable_recursion_pending();
                        it.increment(iterationError);
                        if (iterationError)
                            return Result<std::vector<FileInfo>>(SmithError::fromErrno(iterationError.value()));
                        continue;
                    }
                    if (S_ISDIR(entryStat.st_mode) &&
                        (entryStat.st_mode & (S_IRUSR | S_IXUSR)) != (S_IRUSR | S_IXUSR)) {
                        it.disable_recursion_pending();
                    }
                }
                if (it->path().filename().string().find(pattern) != std::string::npos) {
                    if (result.size() >= maximumSearchResults) {
                        return Result<std::vector<FileInfo>>(SmithError(
                            ErrorCategory::InvalidArgument, E2BIG,
                            "search produced more than 5000 results; narrow the search"));
                    }
                    result.push_back(makeFileInfo(*it));
                }
                it.increment(iterationError);
                if (iterationError)
                    return Result<std::vector<FileInfo>>(SmithError::fromErrno(iterationError.value()));
            }
            return Result<std::vector<FileInfo>>(std::move(result));
        } catch (const fs::filesystem_error& ex) {
            return Result<std::vector<FileInfo>>(SmithError::fromErrno(ex.code().value()));
        } catch (const std::exception& ex) {
            return Result<std::vector<FileInfo>>(SmithError(ErrorCategory::Io, 0, ex.what()));
        }
    }

    Result<void> copyFile(const std::string& src, const std::string& dst) {
        constexpr std::uint64_t maximumCopySize = 16 * 1024 * 1024;
        if (src.empty() || dst.empty() || src.size() > 4096 || dst.size() > 4096)
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "copy paths must be non-empty and no longer than 4096 bytes"));
        if (fs::path(src).lexically_normal() == fs::path(dst).lexically_normal())
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "source and destination paths must differ"));

        // Copy only regular files until recursive directory copying can be
        // implemented with the same descriptor-relative guarantees. Resolve
        // both parents without symlinks, then pin them for the whole operation.
        std::string sourceLeaf;
        std::string destinationLeaf;
        const int sourceDirectory = openParentDirectoryNoSymlinks(src, sourceLeaf);
        if (sourceDirectory < 0)
            return Result<void>(SmithError::fromErrno(errno));
        const int destinationDirectory = openParentDirectoryNoSymlinks(dst, destinationLeaf);
        if (destinationDirectory < 0) {
            const int error = errno;
            close(sourceDirectory);
            return Result<void>(SmithError::fromErrno(error));
        }

        const int sourceFd = openat(sourceDirectory, sourceLeaf.c_str(),
                                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (sourceFd < 0) {
            const int error = errno;
            close(sourceDirectory);
            close(destinationDirectory);
            return Result<void>(SmithError::fromErrno(error));
        }

        struct stat sourceMetadata{};
        if (fstat(sourceFd, &sourceMetadata) != 0) {
            const int error = errno;
            close(sourceFd);
            close(sourceDirectory);
            close(destinationDirectory);
            return Result<void>(SmithError::fromErrno(error));
        }
        if (!S_ISREG(sourceMetadata.st_mode) || sourceMetadata.st_size < 0 ||
            static_cast<std::uint64_t>(sourceMetadata.st_size) > maximumCopySize) {
            close(sourceFd);
            close(sourceDirectory);
            close(destinationDirectory);
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                "copy source must be a regular file no larger than 16 MiB"));
        }

        const int destinationFd = openat(destinationDirectory, destinationLeaf.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
        if (destinationFd < 0) {
            const int error = errno;
            close(sourceFd);
            close(sourceDirectory);
            close(destinationDirectory);
            return Result<void>(SmithError::fromErrno(error));
        }

        bool success = true;
        int failure = 0;
        char buffer[8192];
        std::uint64_t total = 0;
        while (success) {
            const ssize_t count = read(sourceFd, buffer, sizeof(buffer));
            if (count == 0) break;
            if (count < 0) {
                if (errno == EINTR) continue;
                failure = errno;
                success = false;
                break;
            }
            total += static_cast<std::uint64_t>(count);
            if (total > maximumCopySize) {
                failure = EFBIG;
                success = false;
                break;
            }
            ssize_t written = 0;
            while (written < count) {
                const ssize_t amount = write(destinationFd, buffer + written,
                                             static_cast<std::size_t>(count - written));
                if (amount < 0 && errno == EINTR) continue;
                if (amount <= 0) {
                    failure = amount == 0 ? EIO : errno;
                    success = false;
                    break;
                }
                written += amount;
            }
        }

        if (success && fsync(destinationFd) != 0) {
            failure = errno;
            success = false;
        }
        if (close(destinationFd) != 0 && success) {
            failure = errno;
            success = false;
        }
        close(sourceFd);
        if (!success) {
            // Remove only the file created by this operation, using the same
            // pinned destination directory descriptor. Never re-resolve a
            // pathname during rollback.
            unlinkat(destinationDirectory, destinationLeaf.c_str(), 0);
        }
        close(sourceDirectory);
        close(destinationDirectory);

        if (!success)
            return Result<void>(SmithError::fromErrno(failure ? failure : EIO));
        return Result<void>(SmithError::Ok());
    }

    Result<void> moveFile(const std::string& src, const std::string& dst) {
        if (src.empty() || dst.empty() || src.size() > 4096 || dst.size() > 4096)
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "move paths must be non-empty and no longer than 4096 bytes"));
        if (fs::path(src).lexically_normal() == fs::path(dst).lexically_normal())
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "source and destination paths must differ"));
        try {
            // Resolve both parent directories without following any symlink
            // or procfs magic link, then operate relative to pinned dirfds.
            std::string sourceLeaf;
            std::string destinationLeaf;
            const int sourceDirectory = openParentDirectoryNoSymlinks(src, sourceLeaf);
            if (sourceDirectory < 0)
                return Result<void>(SmithError::fromErrno(errno));
            const int destinationDirectory =
                openParentDirectoryNoSymlinks(dst, destinationLeaf);
            if (destinationDirectory < 0) {
                const int error = errno;
                close(sourceDirectory);
                return Result<void>(SmithError::fromErrno(error));
            }

#if defined(SYS_renameat2)
            const int result = static_cast<int>(syscall(
                SYS_renameat2, sourceDirectory, sourceLeaf.c_str(),
                destinationDirectory, destinationLeaf.c_str(), RENAME_NOREPLACE));
            const int error = errno;
#else
            const int result = -1;
            const int error = ENOTSUP;
#endif
            close(sourceDirectory);
            close(destinationDirectory);
            if (result != 0) return Result<void>(SmithError::fromErrno(error));
            return Result<void>(SmithError::Ok());
        } catch (const fs::filesystem_error& ex) {
            return Result<void>(SmithError::fromErrno(ex.code().value()));
        } catch (const std::exception& ex) {
            return Result<void>(SmithError(ErrorCategory::Io, 0, ex.what()));
        }
    }

    Result<void> deleteFile(const std::string& path, bool recursive) {
        if (path.empty() || path.size() > 4096)
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "delete path must be non-empty and no longer than 4096 bytes"));

        std::string leaf;
        const int parent = openParentDirectoryNoSymlinks(path, leaf);
        if (parent < 0)
            return Result<void>(SmithError::fromErrno(errno));

        int result;
        if (recursive) {
            result = removeEntryAt(parent, leaf.c_str());
        } else {
            result = unlinkat(parent, leaf.c_str(), 0);
        }
        const int error = errno;
        close(parent);
        if (result != 0) return Result<void>(SmithError::fromErrno(error));
        return Result<void>(SmithError::Ok());
    }

    Result<void> createDirectory(const std::string& path) {
        if (path.empty() || path.size() > 4096)
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "directory path must be non-empty and no longer than 4096 bytes"));

        // Walk from a trusted directory descriptor. O_NOFOLLOW on every
        // component prevents an approved path from being redirected through
        // a symbolic link between components.
        const bool absolute = path.front() == '/';
        int current = open(absolute ? "/" : ".",
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (current < 0) return Result<void>(SmithError::fromErrno(errno));

        std::size_t offset = 0;
        while (offset < path.size()) {
            while (offset < path.size() && path[offset] == '/') ++offset;
            if (offset == path.size()) break;

            const std::size_t componentStart = offset;
            while (offset < path.size() && path[offset] != '/') ++offset;
            const std::string component = path.substr(componentStart, offset - componentStart);
            if (component == ".") continue;
            if (component == "..") {
                close(current);
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                    "parent-directory components are not permitted"));
            }

            if (mkdirat(current, component.c_str(), 0755) != 0 && errno != EEXIST) {
                const int error = errno;
                close(current);
                return Result<void>(SmithError::fromErrno(error));
            }

            const int next = openat(current, component.c_str(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (next < 0) {
                const int error = errno;
                close(current);
                return Result<void>(SmithError::fromErrno(error));
            }
            close(current);
            current = next;
        }

        close(current);
        return Result<void>(SmithError::Ok());
    }

    Result<std::string> readFile(const std::string& path, uint32_t requiredOwner = UINT32_MAX) {
        constexpr std::size_t maximumFileSize = 16 * 1024 * 1024;
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) return Result<std::string>(SmithError::fromErrno(errno));

        struct stat metadata{};
        if (fstat(fd, &metadata) != 0) {
            const int error = errno;
            close(fd);
            return Result<std::string>(SmithError::fromErrno(error));
        }
        if (!S_ISREG(metadata.st_mode)) {
            close(fd);
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
                "only regular files can be read through the filesystem manager"));
        }
        if (requiredOwner != UINT32_MAX &&
            (metadata.st_uid != static_cast<uid_t>(requiredOwner) ||
             !(metadata.st_mode & S_IRUSR))) {
            close(fd);
            return Result<std::string>(SmithError(ErrorCategory::Permission, EACCES,
                "opened file is not caller-owned and readable"));
        }
        if (metadata.st_size < 0 ||
            static_cast<uint64_t>(metadata.st_size) > maximumFileSize) {
            close(fd);
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                "file exceeds the 16 MiB filesystem manager read limit"));
        }

        std::string content;
        content.reserve(static_cast<std::size_t>(metadata.st_size));
        char buffer[8192];
        while (true) {
            const ssize_t count = read(fd, buffer, sizeof(buffer));
            if (count == 0) break;
            if (count < 0) {
                if (errno == EINTR) continue;
                const int error = errno;
                close(fd);
                return Result<std::string>(SmithError::fromErrno(error));
            }
            if (content.size() + static_cast<std::size_t>(count) > maximumFileSize) {
                close(fd);
                return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                    "file grew beyond the 16 MiB filesystem manager read limit"));
            }
            content.append(buffer, static_cast<std::size_t>(count));
        }
        close(fd);
        return Result<std::string>(std::move(content));
    }

    Result<void> writeFile(const std::string& path, const std::string& content) {
        constexpr std::size_t maximumWriteSize = 16 * 1024 * 1024;
        if (path.empty() || path.size() > 4096) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "filesystem path is empty or exceeds 4096 bytes"));
        }
        if (content.size() > maximumWriteSize) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                "file content exceeds the 16 MiB filesystem manager write limit"));
        }

        // Resolve and pin the parent without following symlinks. Write to a
        // private sibling and rename only after the complete contents are
        // durable, so an I/O failure never leaves an existing file truncated.
        std::string leaf;
        const int parentFd = openParentDirectoryNoSymlinks(path, leaf);
        if (parentFd < 0) return Result<void>(SmithError::fromErrno(errno));

        struct stat existing{};
        bool targetExists = false;
        if (fstatat(parentFd, leaf.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
            targetExists = true;
            if (!S_ISREG(existing.st_mode) || existing.st_nlink != 1) {
                close(parentFd);
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                    "writes require a single-link regular file"));
            }
        } else if (errno != ENOENT) {
            const int error = errno;
            close(parentFd);
            return Result<void>(SmithError::fromErrno(error));
        }

        std::string temporaryLeaf;
        int temporaryFd = -1;
        for (int attempt = 0; attempt < 8; ++attempt) {
            std::uint64_t randomValue = 0;
            ssize_t randomBytes;
            do {
                randomBytes = getrandom(&randomValue, sizeof(randomValue), 0);
            } while (randomBytes < 0 && errno == EINTR);
            if (randomBytes != static_cast<ssize_t>(sizeof(randomValue))) {
                const int error = randomBytes < 0 ? errno : EIO;
                close(parentFd);
                return Result<void>(SmithError::fromErrno(error));
            }
            temporaryLeaf = ".smithos-write-" + std::to_string(getpid()) + "-" +
                            std::to_string(randomValue);
            temporaryFd = openat(parentFd, temporaryLeaf.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
            if (temporaryFd >= 0) break;
            if (errno != EEXIST) {
                const int error = errno;
                close(parentFd);
                return Result<void>(SmithError::fromErrno(error));
            }
        }
        if (temporaryFd < 0) {
            const int error = errno == EEXIST ? EEXIST : errno;
            close(parentFd);
            return Result<void>(SmithError::fromErrno(error));
        }

        auto failAndCleanup = [&](int error) -> Result<void> {
            close(temporaryFd);
            unlinkat(parentFd, temporaryLeaf.c_str(), 0);
            close(parentFd);
            return Result<void>(SmithError::fromErrno(error));
        };

        if (targetExists) {
            if (geteuid() == 0 && fchown(temporaryFd, existing.st_uid, existing.st_gid) != 0)
                return failAndCleanup(errno);
            if (fchmod(temporaryFd, existing.st_mode & 0777) != 0)
                return failAndCleanup(errno);
        }

        std::size_t offset = 0;
        while (offset < content.size()) {
            const ssize_t count = write(temporaryFd, content.data() + offset,
                                        content.size() - offset);
            if (count < 0) {
                if (errno == EINTR) continue;
                return failAndCleanup(errno);
            }
            if (count == 0) return failAndCleanup(EIO);
            offset += static_cast<std::size_t>(count);
        }
        if (fsync(temporaryFd) != 0) return failAndCleanup(errno);
        if (close(temporaryFd) != 0) {
            const int error = errno;
            temporaryFd = -1;
            unlinkat(parentFd, temporaryLeaf.c_str(), 0);
            close(parentFd);
            return Result<void>(SmithError::fromErrno(error));
        }
        temporaryFd = -1;

        if (targetExists) {
            struct stat current{};
            if (fstatat(parentFd, leaf.c_str(), &current, AT_SYMLINK_NOFOLLOW) != 0) {
                const int error = errno;
                unlinkat(parentFd, temporaryLeaf.c_str(), 0);
                close(parentFd);
                return Result<void>(SmithError::fromErrno(error));
            }
            if (!S_ISREG(current.st_mode) || current.st_nlink != 1 ||
                current.st_dev != existing.st_dev || current.st_ino != existing.st_ino) {
                unlinkat(parentFd, temporaryLeaf.c_str(), 0);
                close(parentFd);
                return Result<void>(SmithError(ErrorCategory::Permission, ESTALE,
                    "write target changed during the operation"));
            }
            if (renameat(parentFd, temporaryLeaf.c_str(), parentFd, leaf.c_str()) != 0) {
                const int error = errno;
                unlinkat(parentFd, temporaryLeaf.c_str(), 0);
                close(parentFd);
                return Result<void>(SmithError::fromErrno(error));
            }
        } else {
#if defined(SYS_renameat2)
            if (syscall(SYS_renameat2, parentFd, temporaryLeaf.c_str(),
                        parentFd, leaf.c_str(), RENAME_NOREPLACE) != 0) {
                const int error = errno;
                unlinkat(parentFd, temporaryLeaf.c_str(), 0);
                close(parentFd);
                return Result<void>(SmithError::fromErrno(error));
            }
#else
            unlinkat(parentFd, temporaryLeaf.c_str(), 0);
            close(parentFd);
            return Result<void>(SmithError(ErrorCategory::Service, ENOTSUP,
                "atomic no-replace file creation is unavailable"));
#endif
        }

        if (fsync(parentFd) != 0) {
            const int error = errno;
            close(parentFd);
            return Result<void>(SmithError::fromErrno(error));
        }
        close(parentFd);
        return Result<void>(SmithError::Ok());
    }

    int addWatch(const std::string& path, uint32_t mask) {
        int fd = inotify_init1(IN_NONBLOCK);
        if (fd < 0) return -1;
        int wd = inotify_add_watch(fd, path.c_str(), mask);
        if (wd < 0) {
            close(fd);
            return -1;
        }
        return fd;
    }

    void removeWatch(int fd, int wd) {
        if (fd >= 0) {
            if (wd >= 0) inotify_rm_watch(fd, wd);
            close(fd);
        }
    }
};

FilesystemManager::FilesystemManager()
    : ManagerService("filesystem", "org.smithos.FilesystemManager", "/org/smithos/FilesystemManager"),
      impl_(std::make_unique<FileSystemCapabilityImpl>()) {}

Result<void> FilesystemManager::registerSecurityOperations() {
    if (!securityRuntime()) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "filesystem manager has no shared security runtime"));
    }
    const auto registerOperation = [this](
        const std::string& operation,
        smithos::security::ApprovalDispatcher::Executor executor) -> Result<void> {
        return securityRuntime()->registerApprovedOperation(operation, std::move(executor));
    };

    auto registered = registerOperation(
        "filesystem.delete",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 2 ||
                !std::holds_alternative<std::string>(args[0]) ||
                !std::holds_alternative<bool>(args[1])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "filesystem.delete expects a path and recursive flag"));
            }
            return executeApprovedMutation("filesystem.delete", [&] { return deleteFile(std::get<std::string>(args[0]), std::get<bool>(args[1])); });
        });
    if (!registered.ok()) return registered;

    registered = registerOperation(
        "filesystem.write",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 2 ||
                !std::holds_alternative<std::string>(args[0]) ||
                !std::holds_alternative<std::string>(args[1])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "filesystem.write expects a path and content"));
            }
            return executeApprovedMutation("filesystem.write", [&] { return writeFile(std::get<std::string>(args[0]), std::get<std::string>(args[1])); });
        });
    if (!registered.ok()) return registered;

    registered = registerOperation(
        "filesystem.copy",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 2 ||
                !std::holds_alternative<std::string>(args[0]) ||
                !std::holds_alternative<std::string>(args[1])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "filesystem.copy expects source and destination paths"));
            }
            return executeApprovedMutation("filesystem.copy", [&] { return copyFile(std::get<std::string>(args[0]), std::get<std::string>(args[1])); });
        });
    if (!registered.ok()) return registered;

    registered = registerOperation(
        "filesystem.move",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 2 ||
                !std::holds_alternative<std::string>(args[0]) ||
                !std::holds_alternative<std::string>(args[1])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "filesystem.move expects source and destination paths"));
            }
            return executeApprovedMutation("filesystem.move", [&] { return moveFile(std::get<std::string>(args[0]), std::get<std::string>(args[1])); });
        });
    if (!registered.ok()) return registered;

    return registerOperation(
        "filesystem.mkdir",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 || !std::holds_alternative<std::string>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "filesystem.mkdir expects a path"));
            }
            return executeApprovedMutation("filesystem.mkdir", [&] { return createDirectory(std::get<std::string>(args[0])); });
        });
}

Result<void> FilesystemManager::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"ListDirectory", "s", "as", {}, {},
         [this](const smithos::ipc::DBusCallContext& context,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (!context.hasUnixUser || args.size()!=1 || !std::holds_alternative<std::string>(args[0]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(ErrorCategory::Permission,EACCES,"verified caller identity is required"));
             const auto& path=std::get<std::string>(args[0]);
             auto allowed=validateCallerHomePath(context.userId,path,true,false);
             if(!allowed.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(allowed.error());
             auto result=impl_->listDirectory(allowed.value().string(), context.userId);
             if(!result.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(result.error());
             std::vector<smithos::ipc::DBusValue> out;
             for(const auto& item:result.value()) out.emplace_back(item.path);
             return Result<std::vector<smithos::ipc::DBusValue>>(std::move(out));
         }},
        {"GetFileInfo", "s", "s", {}, {},
         [this](const smithos::ipc::DBusCallContext& context,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (!context.hasUnixUser || args.size()!=1 || !std::holds_alternative<std::string>(args[0]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(ErrorCategory::Permission,EACCES,"verified caller identity is required"));
             const auto& path=std::get<std::string>(args[0]);
             auto allowed=validateCallerHomePath(context.userId,path,false,false);
             if(!allowed.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(allowed.error());
             auto result=getFileInfo(allowed.value().string());
             if(!result.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(result.error());
             return Result<std::vector<smithos::ipc::DBusValue>>({result.value().path});
         }},
        {"SearchFiles", "ss", "as", {}, {},
         [this](const smithos::ipc::DBusCallContext& context,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (!context.hasUnixUser || args.size()!=2 || !std::holds_alternative<std::string>(args[0]) ||
                 !std::holds_alternative<std::string>(args[1]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(ErrorCategory::Permission,EACCES,"verified caller identity is required"));
             const auto& root=std::get<std::string>(args[1]);
             auto allowed=validateCallerHomePath(context.userId,root,true,false);
             if(!allowed.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(allowed.error());
             auto result=impl_->searchFiles(std::get<std::string>(args[0]),allowed.value().string(),context.userId);
             if(!result.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(result.error());
             std::vector<smithos::ipc::DBusValue> out;
             for(const auto& item:result.value()) out.emplace_back(item.path);
             return Result<std::vector<smithos::ipc::DBusValue>>(std::move(out));
         }},
        {"CopyFile", "ss", "", {},
         [this](const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 2 || !std::holds_alternative<std::string>(args[0]) ||
                 !std::holds_alternative<std::string>(args[1]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::InvalidArgument, EINVAL, "CopyFile expects two strings"));
             auto res = copyFile(std::get<std::string>(args[0]), std::get<std::string>(args[1]));
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(std::vector<smithos::ipc::DBusValue>{});
         }},
        {"MoveFile", "ss", "", {},
         [this](const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 2 || !std::holds_alternative<std::string>(args[0]) ||
                 !std::holds_alternative<std::string>(args[1]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::InvalidArgument, EINVAL, "MoveFile expects two strings"));
             auto res = moveFile(std::get<std::string>(args[0]), std::get<std::string>(args[1]));
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(std::vector<smithos::ipc::DBusValue>{});
         }},
        {"DeleteFile", "sb", "", {},
         [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 2 || !std::holds_alternative<std::string>(args[0]) ||
                 !std::holds_alternative<bool>(args[1]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(ErrorCategory::InvalidArgument, 0, "DeleteFile expects a string and boolean"));
             auto res = deleteFile(std::get<std::string>(args[0]), std::get<bool>(args[1]));
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(std::vector<smithos::ipc::DBusValue>{});
         }},
        {"CreateDirectory", "s", "", {},
         [this](const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 1 || !std::holds_alternative<std::string>(args[0]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::InvalidArgument, EINVAL, "CreateDirectory expects one string"));
             auto res = createDirectory(std::get<std::string>(args[0]));
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(std::vector<smithos::ipc::DBusValue>{});
         }},
        {"ReadFile", "s", "s", {}, {},
         [this](const smithos::ipc::DBusCallContext& context,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (!context.hasUnixUser || args.size()!=1 || !std::holds_alternative<std::string>(args[0]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(ErrorCategory::Permission,EACCES,"verified caller identity is required"));
             const auto& path=std::get<std::string>(args[0]);
             auto allowed=validateCallerHomePath(context.userId,path,false,true);
             if(!allowed.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(allowed.error());
             auto result=impl_->readFile(allowed.value().string(),context.userId);
             if(!result.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(result.error());
             return Result<std::vector<smithos::ipc::DBusValue>>({result.value()});
         }},
        {"WatchDirectory", "s", "", {}, {},
         [this](const smithos::ipc::DBusCallContext& context,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (!context.hasUnixUser || args.size() != 1 ||
                 !std::holds_alternative<std::string>(args[0]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::Permission, EACCES, "verified caller identity is required"));
             auto allowed = validateCallerHomePath(
                 context.userId, std::get<std::string>(args[0]), true, false);
             if (!allowed.ok())
                 return Result<std::vector<smithos::ipc::DBusValue>>(allowed.error());
             auto result = watchDirectoryForOwner(allowed.value().string(), context.sender);
             if (!result.ok())
                 return Result<std::vector<smithos::ipc::DBusValue>>(result.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(
                 std::vector<smithos::ipc::DBusValue>{});
         }},
        {"UnwatchDirectory", "s", "", {}, {},
         [this](const smithos::ipc::DBusCallContext& context,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (!context.hasUnixUser || args.size() != 1 ||
                 !std::holds_alternative<std::string>(args[0]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::Permission, EACCES, "verified caller identity is required"));
             auto allowed = validateCallerHomePath(
                 context.userId, std::get<std::string>(args[0]), true, false);
             if (!allowed.ok())
                 return Result<std::vector<smithos::ipc::DBusValue>>(allowed.error());
             auto result = unwatchDirectoryForOwner(allowed.value().string(), context.sender);
             if (!result.ok())
                 return Result<std::vector<smithos::ipc::DBusValue>>(result.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(
                 std::vector<smithos::ipc::DBusValue>{});
         }},
        {"WriteFile", "ss", "", {},
         [this](const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 2 || !std::holds_alternative<std::string>(args[0]) ||
                 !std::holds_alternative<std::string>(args[1]))
                 return Result<std::vector<smithos::ipc::DBusValue>>(SmithError(
                     ErrorCategory::InvalidArgument, EINVAL, "WriteFile expects two strings"));
             auto res = writeFile(std::get<std::string>(args[0]), std::get<std::string>(args[1]));
             if (!res.ok()) return Result<std::vector<smithos::ipc::DBusValue>>(res.error());
             return Result<std::vector<smithos::ipc::DBusValue>>(std::vector<smithos::ipc::DBusValue>{});
         }},
    };

    std::vector<DBusSignalInfo> signals = {
        {"FileChanged", "ss"},
        {"DirectoryChanged", "s"},
    };

    return dbus().registerObject(dbusPath(), dbusInterface(), methods, signals);
}

Result<void> FilesystemManager::unregisterMethods() {
    return dbus().unregisterObject(dbusPath());
}

Result<std::vector<FileInfo>> FilesystemManager::listDirectory(const std::string& path) {
    return impl_->listDirectory(path);
}

Result<FileInfo> FilesystemManager::getFileInfo(const std::string& path) {
    return impl_->getFileInfo(path);
}

Result<std::vector<FileInfo>> FilesystemManager::searchFiles(const std::string& pattern, const std::string& rootPath) {
    return impl_->searchFiles(pattern, rootPath);
}

Result<void> FilesystemManager::copyFile(const std::string& src, const std::string& dst) {
    if (!isApprovedMutation("filesystem.copy")) return Result<void>(directMutationDenied("filesystem.copy"));
    return impl_->copyFile(src, dst);
}

Result<void> FilesystemManager::moveFile(const std::string& src, const std::string& dst) {
    if (!isApprovedMutation("filesystem.move")) return Result<void>(directMutationDenied("filesystem.move"));
    return impl_->moveFile(src, dst);
}

Result<void> FilesystemManager::deleteFile(const std::string& path, bool recursive) {
    if (!isApprovedMutation("filesystem.delete")) return Result<void>(directMutationDenied("filesystem.delete"));
    return impl_->deleteFile(path, recursive);
}

Result<void> FilesystemManager::createDirectory(const std::string& path) {
    if (!isApprovedMutation("filesystem.mkdir")) return Result<void>(directMutationDenied("filesystem.mkdir"));
    return impl_->createDirectory(path);
}

Result<std::string> FilesystemManager::readFile(const std::string& path) {
    return impl_->readFile(path);
}

Result<void> FilesystemManager::writeFile(const std::string& path, const std::string& content) {
    if (!isApprovedMutation("filesystem.write")) return Result<void>(directMutationDenied("filesystem.write"));
    return impl_->writeFile(path, content);
}

FilesystemManager::~FilesystemManager() {
    watchRunning_.store(false, std::memory_order_release);
    if (watchThread_.joinable()) watchThread_.join();
    std::lock_guard<std::mutex> lock(watchMutex_);
    if (watchFd_ >= 0) {
        for (const auto& [path, watch] : watchDescriptors_) {
            (void)path;
            if (watch.descriptor >= 0) inotify_rm_watch(watchFd_, watch.descriptor);
        }
        close(watchFd_);
        watchFd_ = -1;
    }
    watchDescriptors_.clear();
}

Result<void> FilesystemManager::watchDirectory(const std::string& requestedPath) {
    return watchDirectoryForOwner(requestedPath, {});
}

Result<void> FilesystemManager::watchDirectoryForOwner(
    const std::string& requestedPath, const std::string& owner) {
    if (!owner.empty() && (owner.front() != ':' ||
        !dbus_validate_bus_name(owner.c_str(), nullptr))) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
            "directory watch owner must be an authenticated unique D-Bus name"));
    }
    if (requestedPath.empty() || requestedPath.size() > 4096) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
            "directory watch path is empty or too long"));
    }

    // Pin the requested directory without following symlinks in any path
    // component. inotify_add_watch is then applied through the pinned procfs
    // descriptor, avoiding a path-replacement race between validation/watch.
    std::string leaf;
    const int parentFd = openParentDirectoryNoSymlinks(requestedPath, leaf);
    if (parentFd < 0) return Result<void>(SmithError::fromErrno(errno));
    const int directoryFd = openat(parentFd, leaf.c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    const int openError = errno;
    close(parentFd);
    if (directoryFd < 0) return Result<void>(SmithError::fromErrno(openError));

    struct stat directoryStatus{};
    if (fstat(directoryFd, &directoryStatus) != 0) {
        const int error = errno;
        close(directoryFd);
        return Result<void>(SmithError::fromErrno(error));
    }
    if (!S_ISDIR(directoryStatus.st_mode)) {
        close(directoryFd);
        return Result<void>(SmithError::fromErrno(ENOTDIR));
    }
    char descriptorPath[64]{};
    std::snprintf(descriptorPath, sizeof(descriptorPath), "/proc/self/fd/%d", directoryFd);
    std::array<char, 4097> resolvedPath{};
    const ssize_t resolvedLength = readlink(descriptorPath, resolvedPath.data(),
                                             resolvedPath.size() - 1);
    if (resolvedLength <= 0 || static_cast<std::size_t>(resolvedLength) >= resolvedPath.size() - 1) {
        const int error = resolvedLength < 0 ? errno : ENAMETOOLONG;
        close(directoryFd);
        return Result<void>(SmithError::fromErrno(error));
    }
    resolvedPath[static_cast<std::size_t>(resolvedLength)] = '\0';
    const std::string path(resolvedPath.data(), static_cast<std::size_t>(resolvedLength));
    if (path.size() >= 10 && path.compare(path.size() - 10, 10, " (deleted)") == 0) {
        close(directoryFd);
        return Result<void>(SmithError(ErrorCategory::Io, ENOENT,
            "cannot watch a deleted directory"));
    }

    std::lock_guard<std::mutex> lock(watchMutex_);
    if (watchDescriptors_.find(path) != watchDescriptors_.end()) {
        close(directoryFd);
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EEXIST,
            "directory is already being watched"));
    }
    if (watchDescriptors_.size() >= 128) {
        close(directoryFd);
        return Result<void>(SmithError(ErrorCategory::Permission, ENOSPC,
            "filesystem manager watch limit reached"));
    }

    if (watchFd_ < 0) {
        watchFd_ = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (watchFd_ < 0) {
            const int error = errno;
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }
    }

    constexpr uint32_t watchMask = IN_CREATE | IN_DELETE | IN_MOVED_FROM |
        IN_MOVED_TO | IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF |
        IN_MOVE_SELF | IN_UNMOUNT;
    const int descriptor = inotify_add_watch(watchFd_, descriptorPath, watchMask);
    const int watchError = errno;
    close(directoryFd);
    if (descriptor < 0) return Result<void>(SmithError::fromErrno(watchError));
    watchDescriptors_.emplace(path, DirectoryWatch{descriptor, owner});

    if (!watchRunning_.exchange(true, std::memory_order_acq_rel)) {
        if (watchThread_.joinable()) watchThread_.join();
        try {
            watchThread_ = std::thread([this] {
                alignas(inotify_event) std::array<char, 16 * 1024> buffer{};
                while (watchRunning_.load(std::memory_order_acquire)) {
                    pollfd descriptor{watchFd_, POLLIN, 0};
                    const int ready = poll(&descriptor, 1, 250);
                    if (ready < 0) {
                        if (errno == EINTR) continue;
                        SMITHOS_ERROR("filesystem-manager",
                            std::string("directory watch poll failed: ") + std::strerror(errno));
                        break;
                    }
                    if (ready == 0) continue;
                    if (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                        SMITHOS_ERROR("filesystem-manager", "directory watch descriptor became unavailable");
                        break;
                    }
                    if (!(descriptor.revents & POLLIN)) continue;

                    for (;;) {
                        const ssize_t count = read(watchFd_, buffer.data(), buffer.size());
                        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        if (count < 0 && errno == EINTR) continue;
                        if (count <= 0) {
                            if (count < 0)
                                SMITHOS_ERROR("filesystem-manager",
                                    std::string("directory watch read failed: ") + std::strerror(errno));
                            watchRunning_.store(false, std::memory_order_release);
                            return;
                        }
                        std::size_t offset = 0;
                        while (offset + sizeof(inotify_event) <= static_cast<std::size_t>(count)) {
                            const auto* event = reinterpret_cast<const inotify_event*>(
                                buffer.data() + offset);
                            std::string watchedPath;
                            {
                                std::lock_guard<std::mutex> eventLock(watchMutex_);
                                std::string watchOwner;
                                for (const auto& [candidate, watch] : watchDescriptors_) {
                                    if (watch.descriptor == event->wd) {
                                        watchedPath = candidate;
                                        watchOwner = watch.owner;
                                        break;
                                    }
                                }
                            }
                            if (!watchedPath.empty()) {
                                std::string detail = watchedPath;
                                if (event->len > 0) {
                                    const std::size_t nameLength = strnlen(event->name, event->len);
                                    if (nameLength > 0) detail += "/" + std::string(event->name, nameLength);
                                }
                                SMITHOS_DEBUG("filesystem-manager",
                                    "directory watch event received (mask=" +
                                    std::to_string(event->mask) + ")");
                                // Filesystem paths and activity are private to the
                                // requester that registered this watch. Never emit
                                // a broadcast signal on the shared system bus.
                                if (!watchOwner.empty()) {
                                    auto emitted = dbus().emitSignalTo(
                                        watchOwner, dbusInterface(), "DirectoryChanged", dbusPath(),
                                        std::vector<smithos::ipc::DBusValue>{detail});
                                    if (!emitted.ok()) {
                                        SMITHOS_WARN("filesystem-manager",
                                            "could not publish directory event to its owner: " +
                                            emitted.error().message());
                                    }
                                }
                            }
                            offset += sizeof(inotify_event) + event->len;
                        }
                    }
                }
                watchRunning_.store(false, std::memory_order_release);
            });
        } catch (const std::system_error& error) {
            watchRunning_.store(false, std::memory_order_release);
            inotify_rm_watch(watchFd_, descriptor);
            watchDescriptors_.erase(path);
            return Result<void>(SmithError(ErrorCategory::Service, error.code().value(),
                "could not start directory watch worker"));
        }
    }
    return Result<void>(SmithError::Ok());
}

Result<void> FilesystemManager::unwatchDirectory(const std::string& requestedPath) {
    return unwatchDirectoryForOwner(requestedPath, {});
}

Result<void> FilesystemManager::unwatchDirectoryForOwner(
    const std::string& requestedPath, const std::string& owner) {
    if (requestedPath.empty() || requestedPath.size() > 4096) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
            "directory unwatch path is empty or too long"));
    }
    std::error_code pathError;
    const auto canonical = fs::canonical(requestedPath, pathError);
    if (pathError || !canonical.is_absolute()) {
        return Result<void>(SmithError(ErrorCategory::Io,
            pathError ? pathError.value() : EINVAL,
            "could not canonicalize directory unwatch path"));
    }
    const std::string path = canonical.string();

    std::lock_guard<std::mutex> lock(watchMutex_);
    const auto found = watchDescriptors_.find(path);
    if (found == watchDescriptors_.end())
        return Result<void>(SmithError(ErrorCategory::NotFound, ENOENT,
            "directory is not being watched"));
    if (found->second.owner != owner)
        return Result<void>(SmithError(ErrorCategory::Permission, EACCES,
            "directory watch belongs to a different requester"));
    if (inotify_rm_watch(watchFd_, found->second.descriptor) != 0 && errno != EINVAL)
        return Result<void>(SmithError::fromErrno(errno));
    watchDescriptors_.erase(found);
    return Result<void>(SmithError::Ok());
}

}
