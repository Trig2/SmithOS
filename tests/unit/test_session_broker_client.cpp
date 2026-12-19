#include <gtest/gtest.h>

#include <cstdlib>
#include <cerrno>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/socket.h>
#include <thread>

#include "smithos/ipc/session_broker_client.hpp"

using namespace smithos::ipc;
using namespace smithos::ipc::session_broker;

TEST(SessionBrokerClientTest, RejectsUntrustedBackendIdentity) {
    VerifiedUserSession session{"c42", static_cast<uid_t>(geteuid()), "wayland", "/tmp"};
    EXPECT_FALSE(connectToVerifiedSessionBroker(session, static_cast<uid_t>(geteuid() + 1)).ok());
}

TEST(SessionBrokerClientTest, RejectsMalformedSessionAndRuntimePaths) {
    VerifiedUserSession session{"../escape", static_cast<uid_t>(geteuid()), "wayland", "/tmp"};
    EXPECT_FALSE(connectToVerifiedSessionBroker(session, geteuid()).ok());
    session.sessionId = "c42";
    session.runtimePath.clear();
    EXPECT_FALSE(connectToVerifiedSessionBroker(session, geteuid()).ok());
}

TEST(SessionBrokerClientTest, RefusesMissingOrUnsafeSessionEndpoint) {
    char pattern[] = "/tmp/smithos-client-test-XXXXXX";
    char* created = mkdtemp(pattern);
    ASSERT_NE(created, nullptr);
    const std::string runtime = created;
    ASSERT_EQ(chmod(runtime.c_str(), 0700), 0);
    VerifiedUserSession session{"c42", static_cast<uid_t>(geteuid()), "wayland", runtime};
    EXPECT_FALSE(connectToVerifiedSessionBroker(session, geteuid()).ok());
    std::error_code error;
    std::filesystem::remove_all(runtime, error);
}


TEST(SessionBrokerClientTest, ExchangesTypedLaunchRequestAndReturnsPid) {
    int sockets[2]{-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    std::thread broker([&] {
        auto packet = receivePacket(sockets[1]);
        ASSERT_TRUE(packet.ok());
        auto request = decodeLaunchRequest(packet.value());
        ASSERT_TRUE(request.ok());
        EXPECT_EQ(request.value().requestId, 71u);
        EXPECT_EQ(request.value().executable, "/usr/bin/true");
        EXPECT_EQ(request.value().arguments, (std::vector<std::string>{"--help"}));
        auto response = encodeLaunchResponse(LaunchResponse{71, 0, 4242});
        ASSERT_TRUE(response.ok());
        EXPECT_TRUE(sendPacket(sockets[1], response.value()).ok());
    });

    auto result = requestLaunch(sockets[0],
        LaunchRequest{71, "/usr/bin/true", {"--help"}});
    EXPECT_TRUE(result.ok());
    if (result.ok()) { EXPECT_EQ(result.value(), 4242); }
    close(sockets[0]);
    close(sockets[1]);
    broker.join();
}

TEST(SessionBrokerClientTest, RejectsMismatchedResponseRequestId) {
    int sockets[2]{-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    std::thread broker([&] {
        auto packet = receivePacket(sockets[1]);
        ASSERT_TRUE(packet.ok());
        auto response = encodeLaunchResponse(LaunchResponse{99, 0, 4242});
        ASSERT_TRUE(response.ok());
        EXPECT_TRUE(sendPacket(sockets[1], response.value()).ok());
    });

    auto result = requestLaunch(sockets[0],
        LaunchRequest{72, "/usr/bin/true", {}});
    EXPECT_FALSE(result.ok());
    if (!result.ok()) { EXPECT_EQ(result.error().code(), EPROTO); }
    close(sockets[0]);
    close(sockets[1]);
    broker.join();
}

TEST(SessionBrokerClientTest, ReportsBrokerExecError) {
    int sockets[2]{-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    std::thread broker([&] {
        auto packet = receivePacket(sockets[1]);
        ASSERT_TRUE(packet.ok());
        auto response = encodeLaunchResponse(LaunchResponse{73, ENOENT, -1});
        ASSERT_TRUE(response.ok());
        EXPECT_TRUE(sendPacket(sockets[1], response.value()).ok());
    });

    auto result = requestLaunch(sockets[0],
        LaunchRequest{73, "/does/not/exist", {}});
    EXPECT_FALSE(result.ok());
    if (!result.ok()) { EXPECT_EQ(result.error().code(), ENOENT); }
    close(sockets[0]);
    close(sockets[1]);
    broker.join();
}


TEST(SessionBrokerClientTest, EnforcesResponseTimeout) {
    int sockets[2]{-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    auto result = requestLaunch(sockets[0],
        LaunchRequest{74, "/usr/bin/true", {}}, 25);
    EXPECT_FALSE(result.ok());
    if (!result.ok()) {
        EXPECT_TRUE(result.error().code() == EAGAIN ||
                    result.error().code() == EWOULDBLOCK);
    }
    close(sockets[0]);
    close(sockets[1]);
}

TEST(SessionBrokerClientTest, RejectsInvalidResponseTimeout) {
    int sockets[2]{-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    auto result = requestLaunch(sockets[0],
        LaunchRequest{75, "/usr/bin/true", {}}, 0);
    EXPECT_FALSE(result.ok());
    if (!result.ok()) { EXPECT_EQ(result.error().code(), EINVAL); }
    close(sockets[0]);
    close(sockets[1]);
}
