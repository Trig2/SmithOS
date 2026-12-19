#include <gtest/gtest.h>

#include <smithos/security/approval_broker.hpp>

using namespace smithos::security;

namespace {
class TestAuthenticator final : public ApprovalAuthenticator {
public:
    bool succeed = true;
    std::string principal = "human:uid:1000";
    int calls = 0;

    smithos::core::Result<std::string> authenticate(
        const smithos::ipc::DBusCallContext& caller,
        const ApprovalSummary& request,
        bool approved) override {
        ++calls;
        lastUid = caller.userId;
        lastOperation = request.operation;
        lastDecision = approved;
        if (!succeed) {
            return smithos::core::SmithError(
                smithos::core::ErrorCategory::Permission, 0, "interactive authentication denied");
        }
        return principal;
    }

    uint32_t lastUid = 0;
    std::string lastOperation;
    bool lastDecision = false;
};

class TestAuditLogger final {
};
}

TEST(ApprovalBrokerTest, RejectsCallerWithoutDaemonVerifiedIdentity) {
    ApprovalManager manager;
    TestAuthenticator authenticator;
    AuditLogger audit;
    ApprovalBroker broker(manager, authenticator, audit);

    smithos::ipc::DBusCallContext caller;
    EXPECT_FALSE(broker.decide(caller, "missing", true).ok());
    EXPECT_EQ(authenticator.calls, 0);
}

TEST(ApprovalBrokerTest, RequiresAuthenticatorAndAuditsBeforeCommittingDecision) {
    ApprovalManager manager;
    TestAuthenticator authenticator;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalBroker broker(manager, authenticator, audit);

    ApprovalRequest request;
    request.requesterPrincipal = "smith-ai:session-1";
    request.operation = "filesystem.delete";
    request.arguments = {{"arg0", "s:12:/tmp/example"}};
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());

    smithos::ipc::DBusCallContext caller;
    caller.sender = ":1.42";
    caller.userId = 1000;
    caller.hasUnixUser = true;

    authenticator.succeed = false;
    EXPECT_FALSE(broker.decide(caller, id.value(), true).ok());
    EXPECT_TRUE(manager.getPending(id.value()).ok());

    authenticator.succeed = true;
    ASSERT_TRUE(broker.decide(caller, id.value(), true).ok());
    EXPECT_EQ(authenticator.lastUid, 1000u);
    EXPECT_EQ(authenticator.lastOperation, "filesystem.delete");
    EXPECT_TRUE(authenticator.lastDecision);
    EXPECT_TRUE(manager.consume(id.value(), request).ok());
    audit.shutdown();
}

TEST(ApprovalBrokerTest, AuditFailureLeavesRequestPending) {
    ApprovalManager manager;
    TestAuthenticator authenticator;
    AuditLogger audit; // intentionally not initialized
    ApprovalBroker broker(manager, authenticator, audit);

    ApprovalRequest request;
    request.requesterPrincipal = "smith-ai:session-1";
    request.operation = "filesystem.delete";
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());

    smithos::ipc::DBusCallContext caller;
    caller.sender = ":1.43";
    caller.userId = 1000;
    caller.hasUnixUser = true;

    EXPECT_FALSE(broker.decide(caller, id.value(), true).ok());
    EXPECT_TRUE(manager.getPending(id.value()).ok());
}
