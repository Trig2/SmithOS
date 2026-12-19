#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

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
