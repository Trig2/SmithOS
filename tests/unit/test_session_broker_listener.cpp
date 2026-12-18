#include <gtest/gtest.h>

#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

#include "smithos/ipc/session_broker_listener.hpp"

using namespace smithos::ipc::session_broker;

namespace {
class RuntimeDirectoryFixture : public ::testing::Test {
protected:
    void SetUp() override {
        char pattern[] = "/tmp/smithos-broker-test-XXXXXX";
        char* created = mkdtemp(pattern);
        ASSERT_NE(created, nullptr);
        path = created;
        ASSERT_EQ(chmod(path.c_str(), 0700), 0);
    }
    void TearDown() override {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
    std::string path;
};
}

TEST_F(RuntimeDirectoryFixture, RefusesRootAndWrongExpectedIdentity) {
    if (geteuid() == 0) {
        EXPECT_FALSE(createUserSessionListener(path, 1000).ok());
    } else {
        EXPECT_FALSE(createUserSessionListener(path, 0).ok());
        EXPECT_FALSE(createUserSessionListener(path, static_cast<uid_t>(geteuid() + 1)).ok());
    }
}

TEST_F(RuntimeDirectoryFixture, CreatesPrivateSeqPacketListenerForCurrentUser) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    auto created = createUserSessionListener(path, geteuid());
    ASSERT_TRUE(created.ok()) << created.error().message();
    struct stat status {};
    ASSERT_EQ(lstat(created.value().path.c_str(), &status), 0);
    EXPECT_TRUE(S_ISSOCK(status.st_mode));
    EXPECT_EQ(status.st_uid, geteuid());
    EXPECT_EQ(status.st_mode & 0777, 0600);
    EXPECT_TRUE(closeUserSessionListener(created.value()).ok());
    EXPECT_EQ(access((path + "/smithos/session-broker.sock").c_str(), F_OK), -1);
}

TEST_F(RuntimeDirectoryFixture, RefusesExistingSocketPathWithoutReplacingIt) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    std::filesystem::create_directory(path + "/smithos");
    chmod((path + "/smithos").c_str(), 0700);
    const auto socketPath = path + "/smithos/session-broker.sock";
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    ASSERT_GE(fd, 0);
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    ASSERT_LT(socketPath.size(), sizeof(address.sun_path));
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    ASSERT_EQ(bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    EXPECT_FALSE(createUserSessionListener(path, geteuid()).ok());
    struct stat status {};
    EXPECT_EQ(lstat(socketPath.c_str(), &status), 0);
    close(fd);
}
