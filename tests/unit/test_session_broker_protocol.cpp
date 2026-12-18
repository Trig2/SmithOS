#include <gtest/gtest.h>

#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include "smithos/ipc/session_broker_protocol.hpp"

using namespace smithos::ipc::session_broker;

TEST(SessionBrokerProtocolTest, RoundTripsTypedLaunchRequest) {
    LaunchRequest request{42, "/usr/bin/example", {"--flag", "two words", ""}};
    auto encoded = encodeLaunchRequest(request);
    ASSERT_TRUE(encoded.ok());
    auto decoded = decodeLaunchRequest(encoded.value());
    ASSERT_TRUE(decoded.ok());
    EXPECT_EQ(decoded.value().requestId, request.requestId);
    EXPECT_EQ(decoded.value().executable, request.executable);
    EXPECT_EQ(decoded.value().arguments, request.arguments);
}

TEST(SessionBrokerProtocolTest, RejectsRelativeExecutableAndOversizedArguments) {
    EXPECT_FALSE(encodeLaunchRequest({1, "relative", {}}).ok());
    EXPECT_FALSE(encodeLaunchRequest({1, "/bin/true", {std::string(kMaximumArgumentBytes + 1, 'x')}}).ok());
    EXPECT_FALSE(encodeLaunchRequest({1, "/bin/true", {std::string("bad\0arg", 7)}}).ok());
}

TEST(SessionBrokerProtocolTest, RejectsMalformedVersionOperationAndTrailingBytes) {
    auto encoded = encodeLaunchRequest({7, "/bin/true", {}});
    ASSERT_TRUE(encoded.ok());
    auto wrongVersion = encoded.value();
    wrongVersion[5] = 2;
    EXPECT_FALSE(decodeLaunchRequest(wrongVersion).ok());
    auto wrongOperation = encoded.value();
    wrongOperation[7] = 2;
    EXPECT_FALSE(decodeLaunchRequest(wrongOperation).ok());
    auto trailing = encoded.value();
    trailing.push_back(0);
    EXPECT_FALSE(decodeLaunchRequest(trailing).ok());
}

TEST(SessionBrokerProtocolTest, RoundTripsLaunchResponse) {
    auto encoded = encodeLaunchResponse({9, 0, 1234});
    ASSERT_TRUE(encoded.ok());
    auto decoded = decodeLaunchResponse(encoded.value());
    ASSERT_TRUE(decoded.ok());
    EXPECT_EQ(decoded.value().requestId, 9u);
    EXPECT_EQ(decoded.value().processId, 1234);
    auto failed = encodeLaunchResponse({10, 13, -1});
    ASSERT_TRUE(failed.ok());
    EXPECT_EQ(decodeLaunchResponse(failed.value()).value().errorCode, 13);
}

TEST(SessionBrokerProtocolTest, PeerCredentialsComeFromKernel) {
    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    auto credentials = getPeerCredentials(sockets[0]);
    ASSERT_TRUE(credentials.ok());
    EXPECT_EQ(credentials.value().userId, getuid());
    EXPECT_EQ(credentials.value().processId, getpid());
    EXPECT_TRUE(requirePeerUid(sockets[0], getuid()).ok());
    EXPECT_FALSE(requirePeerUid(sockets[0], static_cast<uid_t>(getuid() + 1)).ok());
    close(sockets[0]);
    close(sockets[1]);
}


TEST(SessionBrokerProtocolTest, SendsAndReceivesCompleteSeqPacketRecords) {
    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    const std::vector<uint8_t> packet{1, 2, 3, 4, 5};
    ASSERT_TRUE(sendPacket(sockets[0], packet).ok());
    auto received = receivePacket(sockets[1]);
    ASSERT_TRUE(received.ok());
    EXPECT_EQ(received.value(), packet);
    close(sockets[0]);
    close(sockets[1]);
}

TEST(SessionBrokerProtocolTest, RejectsOversizedAndEmptyPackets) {
    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    std::vector<uint8_t> oversized(kMaximumPacketBytes + 1, 0x5a);
    EXPECT_FALSE(sendPacket(sockets[0], oversized).ok());
    ASSERT_EQ(send(sockets[0], oversized.data(), oversized.size(), MSG_NOSIGNAL),
              static_cast<ssize_t>(oversized.size()));
    auto truncated = receivePacket(sockets[1]);
    EXPECT_FALSE(truncated.ok());
    close(sockets[0]);
    close(sockets[1]);

    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    ASSERT_EQ(send(sockets[0], "", 0, MSG_NOSIGNAL), 0);
    EXPECT_FALSE(receivePacket(sockets[1]).ok());
    close(sockets[0]);
    close(sockets[1]);
}

TEST(SessionBrokerProtocolTest, RejectsInvalidDescriptorsAndWrongSocketTypes) {
    EXPECT_FALSE(sendPacket(-1, {1}).ok());
    EXPECT_FALSE(receivePacket(-1).ok());
    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets), 0);
    EXPECT_FALSE(sendPacket(sockets[0], {1}).ok());
    EXPECT_FALSE(receivePacket(sockets[0]).ok());
    close(sockets[0]);
    close(sockets[1]);
}
