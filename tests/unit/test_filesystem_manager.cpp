#include <gtest/gtest.h>
#include <smithos/managers/filesystem_manager.hpp>
#include <smithos/security/security_runtime.hpp>
#include <filesystem>
#include <fstream>
#include <cerrno>

using namespace smithos::managers;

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
