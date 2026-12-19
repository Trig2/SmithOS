#include <gtest/gtest.h>
#include <smithos/managers/filesystem_manager.hpp>
#include <smithos/security/security_runtime.hpp>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>
#include <thread>
#include <chrono>

using namespace smithos::managers;

// Tests exercise the same trusted execution scope used by the registered
// approval executor without requiring a live Polkit agent or system D-Bus.
class FilesystemManagerTestHarness final : public FilesystemManager {
public:
    smithos::core::Result<void> writeApproved(
        const std::string& path, const std::string& content) {
        return executeApprovedMutation("filesystem.write", [&] {
            return writeFile(path, content);
        });
    }
};

static void setupTest() {
    ManagerService::setUseSystemBus(false);
    ManagerService::setDbusNameRegistrationEnabled(false);
}

TEST(FilesystemManagerTest, CreateAndInitialize) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());
    EXPECT_TRUE(mgr.isHealthy());
    ASSERT_TRUE(mgr.stop().ok());
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, ListDirectory) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_mgr_test";
    fs::create_directories(tmp / "subdir");
    std::ofstream(tmp / "file1.txt") << "content1";
    std::ofstream(tmp / "file2.txt") << "content2";

    auto result = mgr.listDirectory(tmp.string());
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().size(), 3);

    fs::remove_all(tmp);
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(FilesystemManagerTest, GetFileInfo) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_mgr_test2";
    fs::create_directories(tmp);
    std::ofstream(tmp / "test.txt") << "hello";

    auto result = mgr.getFileInfo((tmp / "test.txt").string());
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().name, "test.txt");
    EXPECT_FALSE(result.value().isDirectory);
    EXPECT_EQ(result.value().size, 5);

    fs::remove_all(tmp);
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(FilesystemManagerTest, ReadWriteFile) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_mgr_test3";
    fs::create_directories(tmp);
    fs::path file = tmp / "test.txt";

    auto writeRes = mgr.writeFile(file.string(), "hello world");
    ASSERT_FALSE(writeRes.ok());
    EXPECT_EQ(writeRes.error().category(), smithos::core::ErrorCategory::Permission);

    fs::remove_all(tmp);
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(FilesystemManagerTest, CopyMoveDelete) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_mgr_test4";
    fs::create_directories(tmp);
    fs::path src = tmp / "source.txt";
    fs::path dst = tmp / "dest.txt";
    fs::path moved = tmp / "moved.txt";

    std::ofstream(src) << "content";

    EXPECT_EQ(mgr.copyFile(src.string(), dst.string()).error().category(), smithos::core::ErrorCategory::Permission);
    EXPECT_EQ(mgr.moveFile(src.string(), moved.string()).error().category(), smithos::core::ErrorCategory::Permission);
    EXPECT_EQ(mgr.deleteFile(src.string(), false).error().category(), smithos::core::ErrorCategory::Permission);

    fs::remove_all(tmp);
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(FilesystemManagerTest, CreateDirectory) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_mgr_test5";
    fs::path newDir = tmp / "newdir";

    auto result = mgr.createDirectory(newDir.string());
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::Permission);


    fs::remove_all(tmp);
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(FilesystemManagerTest, SearchFiles) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());
    ASSERT_TRUE(mgr.start().ok());

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_mgr_test6";
    fs::create_directories(tmp / "subdir");
    std::ofstream(tmp / "test_file.txt") << "content";
    std::ofstream(tmp / "subdir" / "another_test.txt") << "content";
    std::ofstream(tmp / "other.txt") << "content";

    auto result = mgr.searchFiles("test", tmp.string());
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().size(), 2);

    fs::remove_all(tmp);
    ASSERT_TRUE(mgr.stop().ok());
}

TEST(FilesystemManagerTest, RegistersApprovalExecutorsForEveryMutation) {
    setupTest();
    smithos::security::SecurityRuntime security;
    FilesystemManager mgr;
    mgr.setSecurityRuntime(&security);

    ASSERT_TRUE(mgr.initialize().ok());

    const auto duplicateExecutor = [](const std::vector<smithos::ipc::DBusValue>&) {
        return smithos::core::Result<void>{};
    };
    // Duplicate registration is rejected, proving these trusted executors
    // were installed by FilesystemManager during initialization.
    EXPECT_FALSE(security.registerApprovedOperation("filesystem.delete", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("filesystem.write", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("filesystem.copy", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("filesystem.move", duplicateExecutor).ok());
    EXPECT_FALSE(security.registerApprovedOperation("filesystem.mkdir", duplicateExecutor).ok());

    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, RejectsSymlinkTargetsWhenReadingFiles) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() / "smithos_fs_symlink_test";
    fs::remove_all(directory);
    fs::create_directories(directory);
    const fs::path target = directory / "target.txt";
    const fs::path link = directory / "link.txt";
    std::ofstream(target) << "protected";
    fs::create_symlink(target, link);

    auto result = mgr.readFile(link.string());
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().code(), ELOOP);

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, RejectsFilesLargerThanReadLimit) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() / "smithos_fs_size_limit_test";
    fs::remove_all(directory);
    fs::create_directories(directory);
    const fs::path file = directory / "large.bin";
    std::ofstream(file).close();
    fs::resize_file(file, 16 * 1024 * 1024 + 1);

    auto result = mgr.readFile(file.string());
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().code(), EFBIG);

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, RejectsDirectoryListingsAboveEntryLimit) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() / "smithos_fs_listing_limit_test";
    fs::remove_all(directory);
    fs::create_directories(directory);
    for (int index = 0; index < 5001; ++index) {
        std::ofstream(directory / ("entry_" + std::to_string(index))) << "x";
    }

    auto result = mgr.listDirectory(directory.string());
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().code(), E2BIG);

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(FilesystemManagerTest, FileInfoDoesNotFollowSymlinksForTargetMetadata) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() / "smithos_fs_info_symlink_test";
    fs::remove_all(directory);
    fs::create_directories(directory);
    const fs::path target = directory / "large_target.txt";
    const fs::path link = directory / "target_link";
    std::ofstream(target) << std::string(4096, 'x');
    fs::create_symlink(target, link);

    auto result = mgr.getFileInfo(link.string());
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().isDirectory);
    EXPECT_EQ(result.value().size, 0u);

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, RejectsOverlongSearchPatterns) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() / "smithos_fs_search_pattern_limit_test";
    fs::remove_all(directory);
    fs::create_directories(directory);

    auto result = mgr.searchFiles(std::string(257, 'x'), directory.string());
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::InvalidArgument);

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(FilesystemManagerTest, AtomicWriteCreatesAndReplacesRegularFiles) {
    setupTest();
    FilesystemManagerTestHarness mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() /
        ("smithos_fs_atomic_write_" + std::to_string(getpid()));
    fs::remove_all(directory);
    fs::create_directories(directory);
    const fs::path file = directory / "document.txt";

    auto created = mgr.writeApproved(file.string(), "first version");
    ASSERT_TRUE(created.ok());
    EXPECT_EQ(std::ifstream(file).good(), true);

    ASSERT_EQ(chmod(file.c_str(), 0640), 0);
    auto replaced = mgr.writeApproved(file.string(), "second version");
    ASSERT_TRUE(replaced.ok());

    std::ifstream input(file);
    std::string contents((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
    EXPECT_EQ(contents, "second version");

    struct stat metadata{};
    ASSERT_EQ(stat(file.c_str(), &metadata), 0);
    EXPECT_EQ(metadata.st_mode & 0777, 0640);

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, AtomicWriteRejectsSymlinkedParentAndFinalTarget) {
    setupTest();
    FilesystemManagerTestHarness mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() /
        ("smithos_fs_atomic_symlink_" + std::to_string(getpid()));
    const fs::path outside = directory / "outside";
    fs::remove_all(directory);
    fs::create_directories(outside);
    fs::create_directory_symlink(outside, directory / "parent-link");
    std::ofstream(outside / "target.txt") << "unchanged";
    fs::create_symlink(outside / "target.txt", directory / "file-link");

    auto parentResult = mgr.writeApproved(
        (directory / "parent-link" / "new.txt").string(), "blocked");
    ASSERT_FALSE(parentResult.ok());

    auto leafResult = mgr.writeApproved(
        (directory / "file-link").string(), "blocked");
    ASSERT_FALSE(leafResult.ok());
    std::ifstream input(outside / "target.txt");
    std::string contents;
    input >> contents;
    EXPECT_EQ(contents, "unchanged");

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, AtomicWriteRejectsHardLinkedTargets) {
    setupTest();
    FilesystemManagerTestHarness mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() /
        ("smithos_fs_atomic_hardlink_" + std::to_string(getpid()));
    fs::remove_all(directory);
    fs::create_directories(directory);
    const fs::path original = directory / "original.txt";
    const fs::path alias = directory / "alias.txt";
    std::ofstream(original) << "protected";
    ASSERT_EQ(link(original.c_str(), alias.c_str()), 0);

    auto result = mgr.writeApproved(original.string(), "replacement");
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().code(), EINVAL);

    std::ifstream input(alias);
    std::string contents;
    input >> contents;
    EXPECT_EQ(contents, "protected");

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}

TEST(FilesystemManagerTest, OversizedAtomicWriteLeavesExistingFileUntouched) {
    setupTest();
    FilesystemManagerTestHarness mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() /
        ("smithos_fs_atomic_limit_" + std::to_string(getpid()));
    fs::remove_all(directory);
    fs::create_directories(directory);
    const fs::path file = directory / "existing.txt";
    std::ofstream(file) << "preserve-me";

    auto result = mgr.writeApproved(file.string(),
        std::string(16 * 1024 * 1024 + 1, 'x'));
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().code(), EFBIG);

    std::ifstream input(file);
    std::string contents;
    input >> contents;
    EXPECT_EQ(contents, "preserve-me");

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(FilesystemManagerTest, ReadFileRejectsNamedPipesWithoutBlocking) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() /
        ("smithos_fs_fifo_read_" + std::to_string(getpid()));
    fs::remove_all(directory);
    fs::create_directories(directory);
    const fs::path fifo = directory / "input.pipe";
    ASSERT_EQ(mkfifo(fifo.c_str(), 0600), 0);

    auto result = mgr.readFile(fifo.string());
    ASSERT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::InvalidArgument);

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(FilesystemManagerTest, SearchDoesNotFollowDirectorySymlinks) {
    setupTest();
    FilesystemManager mgr;
    ASSERT_TRUE(mgr.initialize().ok());

    namespace fs = std::filesystem;
    const fs::path directory = fs::temp_directory_path() /
        ("smithos_fs_search_symlink_" + std::to_string(getpid()));
    const fs::path outside = directory / "outside";
    fs::remove_all(directory);
    fs::create_directories(directory / "root");
    fs::create_directories(outside);
    std::ofstream(directory / "root" / "inside_match.txt") << "inside";
    std::ofstream(outside / "outside_match.txt") << "outside";
    fs::create_directory_symlink(outside, directory / "root" / "external");

    auto result = mgr.searchFiles("match", (directory / "root").string());
    ASSERT_TRUE(result.ok());
    ASSERT_EQ(result.value().size(), 1);
    EXPECT_EQ(result.value().front().name, "inside_match.txt");

    fs::remove_all(directory);
    ASSERT_TRUE(mgr.shutdown().ok());
}


TEST(FilesystemManagerTest, WatchesAndUnwatchesRealDirectories) {
    setupTest();
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() /
        ("smithos_watch_test_" + std::to_string(getpid()));
    fs::remove_all(root);
    ASSERT_TRUE(fs::create_directories(root));

    FilesystemManager manager;
    ASSERT_TRUE(manager.watchDirectory(root.string()).ok());
    auto duplicate = manager.watchDirectory(root.string());
    EXPECT_FALSE(duplicate.ok());
    EXPECT_EQ(duplicate.error().code(), EEXIST);

    // Exercise the inotify reader while the watch is active.
    std::ofstream(root / "created.txt") << "watch event";
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    ASSERT_TRUE(manager.unwatchDirectory(root.string()).ok());
    auto missing = manager.unwatchDirectory(root.string());
    EXPECT_FALSE(missing.ok());
    EXPECT_EQ(missing.error().code(), ENOENT);
    fs::remove_all(root);
}

TEST(FilesystemManagerTest, RejectsSymlinkDirectoryWatches) {
    setupTest();
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() /
        ("smithos_watch_symlink_" + std::to_string(getpid()));
    const fs::path target = root / "target";
    const fs::path link = root / "link";
    fs::remove_all(root);
    ASSERT_TRUE(fs::create_directories(target));
    fs::create_directory_symlink(target, link);
    ASSERT_TRUE(fs::is_symlink(link));

    FilesystemManager manager;
    auto result = manager.watchDirectory(link.string());
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.error().code(), ENOTDIR);
    fs::remove_all(root);
}
