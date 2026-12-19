#include <gtest/gtest.h>

#include <cstdlib>
#include <cerrno>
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
constexpr const char* kSession = "c42";
}

TEST_F(RuntimeDirectoryFixture, RefusesRootWrongIdentityAndInvalidSessionIds) {
    if (geteuid() == 0) {
        EXPECT_FALSE(createUserSessionListener(path, kSession, 1000).ok());
    } else {
        EXPECT_FALSE(createUserSessionListener(path, kSession, 0).ok());
        EXPECT_FALSE(createUserSessionListener(path, kSession, static_cast<uid_t>(geteuid() + 1)).ok());
    }
    EXPECT_FALSE(createUserSessionListener(path, "../escape", geteuid()).ok());
    EXPECT_FALSE(createUserSessionListener(path, "session/other", geteuid()).ok());
}

TEST_F(RuntimeDirectoryFixture, CreatesPrivateSessionSpecificSeqPacketListener) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    auto created = createUserSessionListener(path, kSession, geteuid());
    ASSERT_TRUE(created.ok()) << created.error().message();
    const auto expected = path + "/smithos/sessions/c42/broker.sock";
    EXPECT_EQ(created.value().path, expected);
    struct stat status {};
    ASSERT_EQ(lstat(expected.c_str(), &status), 0);
    EXPECT_TRUE(S_ISSOCK(status.st_mode));
    EXPECT_EQ(status.st_uid, geteuid());
    EXPECT_EQ(status.st_mode & 0777, 0600);
    EXPECT_TRUE(closeUserSessionListener(created.value()).ok());
    EXPECT_EQ(access(expected.c_str(), F_OK), -1);
}

TEST_F(RuntimeDirectoryFixture, DifferentSessionsReceiveDifferentEndpoints) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    auto first = createUserSessionListener(path, "c42", geteuid());
    auto second = createUserSessionListener(path, "c43", geteuid());
    ASSERT_TRUE(first.ok()) << first.error().message();
    ASSERT_TRUE(second.ok()) << second.error().message();
    EXPECT_NE(first.value().path, second.value().path);
    EXPECT_TRUE(closeUserSessionListener(first.value()).ok());
    EXPECT_TRUE(closeUserSessionListener(second.value()).ok());
}

TEST_F(RuntimeDirectoryFixture, CleanupDoesNotUnlinkAReplacedSocket) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    auto listener = createUserSessionListener(path, kSession, geteuid());
    ASSERT_TRUE(listener.ok()) << listener.error().message();

    const std::string socketPath = listener.value().path;
    ASSERT_EQ(unlink(socketPath.c_str()), 0);

    const int replacement = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    ASSERT_GE(replacement, 0);
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    ASSERT_LT(socketPath.size(), sizeof(address.sun_path));
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    ASSERT_EQ(bind(replacement, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);

    ASSERT_TRUE(closeUserSessionListener(listener.value()).ok());
    struct stat replacementStatus {};
    EXPECT_EQ(lstat(socketPath.c_str(), &replacementStatus), 0);
    EXPECT_TRUE(S_ISSOCK(replacementStatus.st_mode));

    close(replacement);
    unlink(socketPath.c_str());
}

TEST_F(RuntimeDirectoryFixture, RemovesOnlyOwnedMode0600StaleSocketForSupervisorRecovery) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    std::filesystem::create_directories(path + "/smithos/sessions/c42");
    chmod((path + "/smithos").c_str(), 0700);
    chmod((path + "/smithos/sessions").c_str(), 0700);
    chmod((path + "/smithos/sessions/c42").c_str(), 0700);
    const auto socketPath = path + "/smithos/sessions/c42/broker.sock";

    const int stale = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    ASSERT_GE(stale, 0);
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    ASSERT_LT(socketPath.size(), sizeof(address.sun_path));
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    const mode_t previousMask = umask(0177);
    const int bindResult = bind(stale, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    umask(previousMask);
    ASSERT_EQ(bindResult, 0);
    close(stale); // Simulate a broker crash without pathname cleanup.

    auto recovered = createUserSessionListener(path, kSession, geteuid());
    ASSERT_TRUE(recovered.ok()) << recovered.error().message();
    struct stat status {};
    ASSERT_EQ(lstat(socketPath.c_str(), &status), 0);
    EXPECT_TRUE(S_ISSOCK(status.st_mode));
    EXPECT_EQ(status.st_uid, geteuid());
    EXPECT_EQ(status.st_mode & 0777, 0600);
    EXPECT_TRUE(closeUserSessionListener(recovered.value()).ok());
}

TEST_F(RuntimeDirectoryFixture, DoesNotReplaceAnActiveSessionBroker) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    auto active = createUserSessionListener(path, kSession, geteuid());
    ASSERT_TRUE(active.ok()) << active.error().message();
    auto duplicate = createUserSessionListener(path, kSession, geteuid());
    EXPECT_FALSE(duplicate.ok());
    EXPECT_EQ(duplicate.error().code(), EADDRINUSE);
    EXPECT_TRUE(closeUserSessionListener(active.value()).ok());
}

TEST_F(RuntimeDirectoryFixture, RefusesExistingSocketPathWithoutReplacingIt) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";
    std::filesystem::create_directories(path + "/smithos/sessions/c42");
    chmod((path + "/smithos").c_str(), 0700);
    chmod((path + "/smithos/sessions").c_str(), 0700);
    chmod((path + "/smithos/sessions/c42").c_str(), 0700);
    const auto socketPath = path + "/smithos/sessions/c42/broker.sock";
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    ASSERT_GE(fd, 0);
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    ASSERT_LT(socketPath.size(), sizeof(address.sun_path));
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    ASSERT_EQ(bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    EXPECT_FALSE(createUserSessionListener(path, kSession, geteuid()).ok());
    struct stat status {};
    EXPECT_EQ(lstat(socketPath.c_str(), &status), 0);
    close(fd);
}
