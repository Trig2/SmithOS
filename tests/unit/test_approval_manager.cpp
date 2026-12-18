#include <gtest/gtest.h>
#include <smithos/security/approval_broker.hpp>

#include <thread>
#include <atomic>

using namespace smithos::security;

namespace {
ApprovalRequest sampleRequest() {
    ApprovalRequest request;
    request.requesterPrincipal = "smith-ai:session-1";
    request.operation = "filesystem.delete";
    request.arguments = {{"path", "/tmp/example"}, {"recursive", "false"}};
    request.lifetime = std::chrono::seconds(30);
    return request;
}

class TestAuthenticator final : public ApprovalAuthenticator {
public:
    std::string principal = "user:1000";
    smithos::core::Result<std::string> authenticate(
        const smithos::ipc::DBusCallContext&,
        const ApprovalSummary&,
        bool) override {
        return principal;
    }
};

class ApprovalHarness {
public:
    ApprovalHarness()
        : broker(manager, authenticator, audit) {
        auditReady = audit.initialize(":memory:").ok();
        caller.sender = ":1.100";
        caller.userId = 1000;
        caller.hasUnixUser = true;
    }

    ApprovalManager manager;
    TestAuthenticator authenticator;
    AuditLogger audit;
    ApprovalBroker broker;
    smithos::ipc::DBusCallContext caller;
    bool auditReady = false;
};
}

TEST(ApprovalManagerTest, RequiresExplicitApprovalBeforeConsume) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    const auto request = sampleRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    EXPECT_FALSE(h.manager.consume(id.value(), request).ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());
    EXPECT_TRUE(h.manager.consume(id.value(), request).ok());
}

TEST(ApprovalManagerTest, RejectsSelfApproval) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    const auto request = sampleRequest();
    h.authenticator.principal = request.requesterPrincipal;
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    EXPECT_FALSE(h.broker.decide(h.caller, id.value(), true).ok());
    h.authenticator.principal = "user:1000";
    EXPECT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());
}

TEST(ApprovalManagerTest, RejectsModifiedArgumentsAndPreservesApproval) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    auto request = sampleRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());

    auto modified = request;
    modified.arguments["path"] = "/etc/shadow";
    EXPECT_FALSE(h.manager.consume(id.value(), modified).ok());
    EXPECT_TRUE(h.manager.consume(id.value(), request).ok());
}

TEST(ApprovalManagerTest, RejectsReplay) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    const auto request = sampleRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());
    ASSERT_TRUE(h.manager.consume(id.value(), request).ok());
    EXPECT_FALSE(h.manager.consume(id.value(), request).ok());
}

TEST(ApprovalManagerTest, RejectsSecondDecision) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    auto id = h.manager.requestApproval(sampleRequest());
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());
    EXPECT_FALSE(h.broker.decide(h.caller, id.value(), false).ok());
}

TEST(ApprovalManagerTest, RejectsInvalidLifetime) {
    ApprovalHarness h;
    auto request = sampleRequest();
    request.lifetime = std::chrono::minutes(6);
    EXPECT_FALSE(h.manager.requestApproval(request).ok());
}

TEST(ApprovalManagerTest, RejectsExpiredRequest) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    auto request = sampleRequest();
    request.lifetime = std::chrono::seconds(1);
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    std::this_thread::sleep_for(std::chrono::milliseconds(1010));
    EXPECT_FALSE(h.broker.decide(h.caller, id.value(), true).ok());
}

TEST(ApprovalManagerTest, ConcurrentConsumeSucceedsOnlyOnce) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    const auto request = sampleRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());

    std::atomic<int> successes{0};
    std::thread first([&] { if (h.manager.consume(id.value(), request).ok()) ++successes; });
    std::thread second([&] { if (h.manager.consume(id.value(), request).ok()) ++successes; });
    first.join();
    second.join();
    EXPECT_EQ(successes.load(), 1);
}
