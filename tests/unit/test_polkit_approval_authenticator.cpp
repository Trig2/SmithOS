#include <gtest/gtest.h>

#include <smithos/security/polkit_approval_authenticator.hpp>

using namespace smithos::security;

TEST(PolkitApprovalAuthenticatorTest, RejectsCallerWithoutDaemonVerifiedIdentity) {
    PolkitAuthority authority;
    PolkitApprovalAuthenticator authenticator(authority);

    ApprovalSummary request;
    request.requestId = "request-1";
    request.operation = "filesystem.delete";

    smithos::ipc::DBusCallContext caller;
    auto result = authenticator.authenticate(caller, request, true);
    EXPECT_FALSE(result.ok());
}

TEST(PolkitApprovalAuthenticatorTest, RejectsIncompleteApprovalContext) {
    PolkitAuthority authority;
    PolkitApprovalAuthenticator authenticator(authority);

    smithos::ipc::DBusCallContext caller;
    caller.sender = ":1.50";
    caller.userId = 1000;
    caller.hasUnixUser = true;

    ApprovalSummary request;
    request.operation = "filesystem.delete"; // Missing immutable request ID.
    auto result = authenticator.authenticate(caller, request, true);
    EXPECT_FALSE(result.ok());
}

TEST(PolkitApprovalAuthenticatorTest, FailsClosedWhenAuthorityIsNotInitialized) {
    PolkitAuthority authority;
    PolkitApprovalAuthenticator authenticator(authority);

    smithos::ipc::DBusCallContext caller;
    caller.sender = ":1.51";
    caller.userId = 1000;
    caller.hasUnixUser = true;

    ApprovalSummary request;
    request.requestId = "request-2";
    request.operation = "filesystem.delete";

    auto result = authenticator.authenticate(caller, request, true);
    EXPECT_FALSE(result.ok());
    EXPECT_NE(result.error().message().find("not initialized"), std::string::npos);
}
