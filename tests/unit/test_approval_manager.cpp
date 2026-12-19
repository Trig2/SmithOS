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

TEST(ApprovalManagerTest, ListsCompletePendingSummariesOnly) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);

    const auto pendingRequest = sampleRequest();
    auto pendingId = h.manager.requestApproval(pendingRequest);
    ASSERT_TRUE(pendingId.ok());

    auto approvedId = h.manager.requestApproval(sampleRequest());
    ASSERT_TRUE(approvedId.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, approvedId.value(), true).ok());

    auto deniedId = h.manager.requestApproval(sampleRequest());
    ASSERT_TRUE(deniedId.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, deniedId.value(), false).ok());

    auto listed = h.manager.listPending();
    ASSERT_TRUE(listed.ok());
    ASSERT_EQ(listed.value().size(), 1u);
    EXPECT_EQ(listed.value().front().requestId, pendingId.value());
    EXPECT_EQ(listed.value().front().requesterPrincipal, pendingRequest.requesterPrincipal);
    EXPECT_EQ(listed.value().front().operation, pendingRequest.operation);
    EXPECT_EQ(listed.value().front().arguments, pendingRequest.arguments);
    EXPECT_GT(listed.value().front().expiresAt, std::chrono::system_clock::now());
}

TEST(ApprovalManagerTest, BoundsPendingListSize) {
    ApprovalManager manager;
    EXPECT_FALSE(manager.listPending(0).ok());
    EXPECT_FALSE(manager.listPending(501).ok());
    auto empty = manager.listPending(1);
    ASSERT_TRUE(empty.ok());
    EXPECT_TRUE(empty.value().empty());
}

TEST(ApprovalManagerTest, AppliesPendingListLimit) {
    ApprovalManager manager;
    auto first = manager.requestApproval(sampleRequest());
    auto second = manager.requestApproval(sampleRequest());
    ASSERT_TRUE(first.ok());
    ASSERT_TRUE(second.ok());

    auto listed = manager.listPending(1);
    ASSERT_TRUE(listed.ok());
    ASSERT_EQ(listed.value().size(), 1u);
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

TEST(ApprovalManagerTest, RejectsSelfApprovalAcrossDbusAndPolicyKitIdentityFormats) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);

    auto request = sampleRequest();
    request.requesterPrincipal = "dbus-sender::1.100|unix-process:4242|unix-user:1000";
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());

    // PolicyKit authenticates the same Unix user using a UID-only principal.
    // The process-bound D-Bus principal must still prevent same-user approval.
    h.authenticator.principal = "unix-user:1000";
    EXPECT_FALSE(h.broker.decide(h.caller, id.value(), true).ok());

    // The rejected attempt leaves the request pending for a different user.
    h.caller.userId = 1001;
    h.authenticator.principal = "unix-user:1001";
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


TEST(ApprovalManagerTest, BoundsStoredApprovalRequests) {
    ApprovalManager manager;
    const auto request = sampleRequest();
    for (std::size_t i = 0; i < ApprovalManager::kMaximumStoredRequests; ++i) {
        auto id = manager.requestApproval(request);
        ASSERT_TRUE(id.ok()) << "failed at request " << i;
    }

    auto overflow = manager.requestApproval(request);
    EXPECT_FALSE(overflow.ok());
}


TEST(ApprovalManagerTest, ExpiredConsumeAttemptPreservesExpiryEvent) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    auto request = sampleRequest();
    request.lifetime = std::chrono::seconds(1);
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());

    std::this_thread::sleep_for(std::chrono::milliseconds(1010));
    EXPECT_FALSE(h.manager.consume(id.value(), request).ok());

    const auto expired = h.manager.purgeExpired();
    ASSERT_EQ(expired.size(), 1u);
    EXPECT_EQ(expired.front(), id.value());
}

TEST(ApprovalManagerTest, ExpiredDecisionAttemptPreservesExpiryEvent) {
    ApprovalHarness h;
    ASSERT_TRUE(h.auditReady);
    auto request = sampleRequest();
    request.lifetime = std::chrono::seconds(1);
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());

    std::this_thread::sleep_for(std::chrono::milliseconds(1010));
    EXPECT_FALSE(h.broker.decide(h.caller, id.value(), true).ok());

    const auto expired = h.manager.purgeExpired();
    ASSERT_EQ(expired.size(), 1u);
    EXPECT_EQ(expired.front(), id.value());
}

TEST(ApprovalManagerTest, ListingExpiredRequestsDoesNotHideExpiryEvents) {
    ApprovalManager manager;
    auto request = sampleRequest();
    request.lifetime = std::chrono::seconds(1);
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());

    std::this_thread::sleep_for(std::chrono::milliseconds(1010));
    auto listed = manager.listPending();
    ASSERT_TRUE(listed.ok());
    EXPECT_TRUE(listed.value().empty());

    const auto expired = manager.purgeExpired();
    ASSERT_EQ(expired.size(), 1u);
    EXPECT_EQ(expired.front(), id.value());
}
