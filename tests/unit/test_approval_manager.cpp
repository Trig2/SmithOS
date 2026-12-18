#include <gtest/gtest.h>
#include <smithos/security/approval_manager.hpp>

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
}

TEST(ApprovalManagerTest, RequiresExplicitApprovalBeforeConsume) {
    ApprovalManager manager;
    const auto request = sampleRequest();
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    EXPECT_FALSE(manager.consume(id.value(), request).ok());
    ASSERT_TRUE(manager.decide(id.value(), "user:1000", true).ok());
    EXPECT_TRUE(manager.consume(id.value(), request).ok());
}

TEST(ApprovalManagerTest, RejectsSelfApproval) {
    ApprovalManager manager;
    const auto request = sampleRequest();
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    EXPECT_FALSE(manager.decide(id.value(), request.requesterPrincipal, true).ok());
    EXPECT_TRUE(manager.decide(id.value(), "user:1000", true).ok());
}

TEST(ApprovalManagerTest, RejectsModifiedArgumentsAndPreservesApproval) {
    ApprovalManager manager;
    auto request = sampleRequest();
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(manager.decide(id.value(), "user:1000", true).ok());

    auto modified = request;
    modified.arguments["path"] = "/etc/shadow";
    EXPECT_FALSE(manager.consume(id.value(), modified).ok());
    EXPECT_TRUE(manager.consume(id.value(), request).ok());
}

TEST(ApprovalManagerTest, RejectsReplay) {
    ApprovalManager manager;
    const auto request = sampleRequest();
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(manager.decide(id.value(), "user:1000", true).ok());
    ASSERT_TRUE(manager.consume(id.value(), request).ok());
    EXPECT_FALSE(manager.consume(id.value(), request).ok());
}

TEST(ApprovalManagerTest, RejectsSecondDecision) {
    ApprovalManager manager;
    auto id = manager.requestApproval(sampleRequest());
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(manager.decide(id.value(), "user:1000", true).ok());
    EXPECT_FALSE(manager.decide(id.value(), "user:1000", false).ok());
}

TEST(ApprovalManagerTest, RejectsInvalidLifetime) {
    ApprovalManager manager;
    auto request = sampleRequest();
    request.lifetime = std::chrono::minutes(6);
    EXPECT_FALSE(manager.requestApproval(request).ok());
}

TEST(ApprovalManagerTest, RejectsExpiredRequest) {
    ApprovalManager manager;
    auto request = sampleRequest();
    request.lifetime = std::chrono::milliseconds(1);
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    EXPECT_FALSE(manager.decide(id.value(), "user:1000", true).ok());
}

TEST(ApprovalManagerTest, ConcurrentConsumeSucceedsOnlyOnce) {
    ApprovalManager manager;
    const auto request = sampleRequest();
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(manager.decide(id.value(), "user:1000", true).ok());

    std::atomic<int> successes{0};
    std::thread first([&] { if (manager.consume(id.value(), request).ok()) ++successes; });
    std::thread second([&] { if (manager.consume(id.value(), request).ok()) ++successes; });
    first.join();
    second.join();
    EXPECT_EQ(successes.load(), 1);
}
