#include <gtest/gtest.h>
#include <smithos/managers/filesystem_manager.hpp>
#include <smithos/security/security_runtime.hpp>
#include <filesystem>
#include <fstream>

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
    ASSERT_TRUE(writeRes.ok());

    auto readRes = mgr.readFile(file.string());
    ASSERT_TRUE(readRes.ok());
    EXPECT_EQ(readRes.value(), "hello world");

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

    auto copyRes = mgr.copyFile(src.string(), dst.string());
    ASSERT_TRUE(copyRes.ok());
    EXPECT_TRUE(fs::exists(dst));

    auto moveRes = mgr.moveFile(dst.string(), moved.string());
    ASSERT_TRUE(moveRes.ok());
    EXPECT_FALSE(fs::exists(dst));
    EXPECT_TRUE(fs::exists(moved));

    auto deleteRes = mgr.deleteFile(moved.string(), false);
    ASSERT_TRUE(deleteRes.ok());
    EXPECT_FALSE(fs::exists(moved));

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
    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(fs::exists(newDir));
    EXPECT_TRUE(fs::is_directory(newDir));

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
