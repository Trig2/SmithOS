#include <gtest/gtest.h>
#include <smithos/system/agent.hpp>
#include <smithos/system/application_capability.hpp>
#include <smithos/system/filesystem_capability.hpp>
#include <smithos/system/process_capability.hpp>
#include <smithos/system/hardware_capability.hpp>
#include <filesystem>
#include <fstream>
#include <csignal>

using namespace smithos::system;

TEST(SystemAgentTest, CreateAndInitialize) {
    auto result = SystemAgentFactory::create();
    ASSERT_TRUE(result.ok());

    auto agent = std::move(result.value());
    EXPECT_TRUE(agent->isHealthy());
    EXPECT_NE(agent->filesystem(), nullptr);
    EXPECT_NE(agent->processes(), nullptr);
    EXPECT_NE(agent->applications(), nullptr);
    EXPECT_NE(agent->services(), nullptr);
    EXPECT_NE(agent->hardware(), nullptr);

    ASSERT_TRUE(agent->shutdown().ok());
}

TEST(FileSystemCapabilityTest, ListDirectory) {
    FileSystemCapability fsc;

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_test";
    fs::create_directories(tmp / "subdir");
    std::ofstream(tmp / "file1.txt") << "content1";
    std::ofstream(tmp / "file2.txt") << "content2";

    auto result = fsc.listDirectory(tmp.string());
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().size(), 3);

    fs::remove_all(tmp);
}

TEST(FileSystemCapabilityTest, GetFileInfo) {
    FileSystemCapability fsc;

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_test2";
    fs::create_directories(tmp);
    std::ofstream(tmp / "test.txt") << "hello";

    auto result = fsc.getFileInfo((tmp / "test.txt").string());
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().name, "test.txt");
    EXPECT_FALSE(result.value().isDirectory);
    EXPECT_EQ(result.value().size, 5);

    fs::remove_all(tmp);
}

TEST(FileSystemCapabilityTest, ReadWriteFile) {
    FileSystemCapability fsc;

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_test3";
    fs::create_directories(tmp);
    fs::path file = tmp / "test.txt";

    auto writeRes = fsc.writeFile(file.string(), "hello world");
    ASSERT_TRUE(writeRes.ok());

    auto readRes = fsc.readFile(file.string());
    ASSERT_TRUE(readRes.ok());
    EXPECT_EQ(readRes.value(), "hello world");

    fs::remove_all(tmp);
}

TEST(FileSystemCapabilityTest, CopyMoveDelete) {
    FileSystemCapability fsc;

    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_fs_test4";
    fs::create_directories(tmp);
    fs::path src = tmp / "source.txt";
    fs::path dst = tmp / "dest.txt";
    fs::path moved = tmp / "moved.txt";

    std::ofstream(src) << "content";

    auto copyRes = fsc.copyFile(src.string(), dst.string());
    ASSERT_TRUE(copyRes.ok());
    EXPECT_TRUE(fs::exists(dst));

    auto moveRes = fsc.moveFile(dst.string(), moved.string());
    ASSERT_TRUE(moveRes.ok());
    EXPECT_FALSE(fs::exists(dst));
    EXPECT_TRUE(fs::exists(moved));

    auto deleteRes = fsc.deleteFile(moved.string(), false);
    ASSERT_TRUE(deleteRes.ok());
    EXPECT_FALSE(fs::exists(moved));

    fs::remove_all(tmp);
}

TEST(ProcessCapabilityTest, ListProcesses) {
    ProcessCapability proc;
    auto result = proc.listProcesses();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    // Check that we can find at least one process with valid info
    bool foundValidProcess = false;
    for (const auto& p : result.value()) {
        if (p.pid > 0 && !p.name.empty()) {
            foundValidProcess = true;
            break;
        }
    }
    EXPECT_TRUE(foundValidProcess);
}

TEST(ProcessCapabilityTest, GetProcessInfo) {
    ProcessCapability proc;
    // First list processes to find a valid PID
    auto listResult = proc.listProcesses();
    ASSERT_TRUE(listResult.ok());
    ASSERT_GT(listResult.value().size(), 0);
    
    int testPid = listResult.value()[0].pid;
    auto result = proc.getProcessInfo(testPid);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().pid, testPid);
    EXPECT_FALSE(result.value().name.empty());
}

TEST(HardwareCapabilityTest, GetHardwareInfo) {
    HardwareCapability hw;
    auto result = hw.getHardwareInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().cpuModel.empty());
    EXPECT_GT(result.value().cpuCores, 0);
    EXPECT_GT(result.value().totalMemory, 0);
}

TEST(HardwareCapabilityTest, GetNetworkInfo) {
    HardwareCapability hw;
    auto result = hw.getNetworkInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_GT(result.value().size(), 0);

    for (const auto& net : result.value()) {
        EXPECT_FALSE(net.interface.empty());
        EXPECT_FALSE(net.ipAddress.empty());
    }
}

TEST(HardwareCapabilityTest, GetPowerInfo) {
    HardwareCapability hw;
    auto result = hw.getPowerInfo();
    ASSERT_TRUE(result.ok());
    EXPECT_GE(result.value().batteryPercent, 0);
    EXPECT_LE(result.value().batteryPercent, 100);
}

TEST(HardwareCapabilityTest, GetSystemUptime) {
    HardwareCapability hw;
    auto result = hw.getSystemUptime();
    ASSERT_TRUE(result.ok());
    EXPECT_FALSE(result.value().empty());
}

TEST(ProcessCapabilityTest, RejectsUnsafeProcessArguments) {
    ProcessCapability proc;

    EXPECT_FALSE(proc.startProcess("", {}).ok());
    EXPECT_FALSE(proc.terminateProcess(1, SIGTERM).ok());
    EXPECT_FALSE(proc.terminateProcess(12345, 0).ok());
}

TEST(ApplicationCapabilityTest, LegacyProcessControlsFailClosed) {
    ApplicationCapability applications;

    auto launch = applications.launchApplication("example.desktop");
    ASSERT_FALSE(launch.ok());
    EXPECT_EQ(launch.error().category(), smithos::core::ErrorCategory::Service);

    auto terminate = applications.terminateApplication(1);
    ASSERT_FALSE(terminate.ok());
    EXPECT_EQ(terminate.error().category(), smithos::core::ErrorCategory::Service);
}

TEST(ProcessCapabilityTest, DirectProcessControlsFailClosed) {
    ProcessCapability processes;

    auto launch = processes.startProcess("/usr/bin/true", {});
    ASSERT_FALSE(launch.ok());
    EXPECT_EQ(launch.error().category(), smithos::core::ErrorCategory::Service);

    auto terminate = processes.terminateProcess(12345, SIGTERM);
    ASSERT_FALSE(terminate.ok());
    EXPECT_EQ(terminate.error().category(), smithos::core::ErrorCategory::Service);

    auto kill = processes.killProcess(12345);
    ASSERT_FALSE(kill.ok());
    EXPECT_EQ(kill.error().category(), smithos::core::ErrorCategory::Service);
}
