#include <gtest/gtest.h>
#include <smithos/security/permission_manager.hpp>
#include <smithos/core/config.hpp>

using namespace smithos::security;
using namespace smithos::core;

TEST(PermissionManagerTest, DefaultPoliciesLoaded) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    auto policy = pm.getPolicy("filesystem.list");
    ASSERT_TRUE(policy.ok());
    EXPECT_EQ(policy.value().classification, OperationClass::ReadOnly);
    EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::Allow);

    policy = pm.getPolicy("filesystem.delete");
    ASSERT_TRUE(policy.ok());
    EXPECT_EQ(policy.value().classification, OperationClass::Privileged);
    EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireElevation);
    EXPECT_TRUE(policy.value().requireExplicitApproval);

    policy = pm.getPolicy("application.install");
    ASSERT_TRUE(policy.ok());
    EXPECT_EQ(policy.value().classification, OperationClass::Privileged);
    EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireElevation);
}

TEST(PermissionManagerTest, AuthorizeAllow) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    AuthorizationRequest req;
    req.requestId = "test-1";
    req.toolName = "filesystem.list";
    req.userId = "albert";
    req.operation = "list";
    req.timestamp = std::chrono::system_clock::now();

    auto result = pm.authorize(req);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().decision, PermissionDecision::Allow);
    EXPECT_FALSE(result.value().requiresConfirmation);
    EXPECT_FALSE(result.value().requiresElevation);
}

TEST(PermissionManagerTest, AuthorizeRequireConfirmation) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    AuthorizationRequest req;
    req.requestId = "test-2";
    req.toolName = "filesystem.write";
    req.userId = "albert";
    req.operation = "write";
    req.timestamp = std::chrono::system_clock::now();

    auto result = pm.authorize(req);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().decision, PermissionDecision::RequireElevation);
    EXPECT_TRUE(result.value().requiresConfirmation);
    EXPECT_TRUE(result.value().requiresElevation);
}

TEST(PermissionManagerTest, AuthorizeRequireElevation) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    AuthorizationRequest req;
    req.requestId = "test-3";
    req.toolName = "application.install";
    req.userId = "albert";
    req.operation = "install";
    req.timestamp = std::chrono::system_clock::now();

    auto result = pm.authorize(req);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().decision, PermissionDecision::RequireElevation);
    EXPECT_TRUE(result.value().requiresElevation);
    EXPECT_TRUE(result.value().requiresConfirmation);
    EXPECT_EQ(result.value().confirmationId, req.requestId);
}

TEST(PermissionManagerTest, DenyUserExplicitly) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    AuthorizationRequest req;
    req.requestId = "test-4";
    req.toolName = "filesystem.list";
    req.userId = "blocked_user";
    req.operation = "list";
    req.timestamp = std::chrono::system_clock::now();

    ASSERT_TRUE(pm.setUserPermission("blocked_user", "filesystem.list", false).ok());

    auto result = pm.authorize(req);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().decision, PermissionDecision::Deny);
}

TEST(PermissionManagerTest, ClassifyOperation) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    EXPECT_EQ(pm.classifyOperation("filesystem.list", "list"), OperationClass::ReadOnly);
    EXPECT_EQ(pm.classifyOperation("filesystem.write", "write"), OperationClass::Privileged);
    EXPECT_EQ(pm.classifyOperation("filesystem.delete", "delete"), OperationClass::Privileged);
    EXPECT_EQ(pm.classifyOperation("service.start", "start"), OperationClass::Privileged);
    EXPECT_EQ(pm.classifyOperation("unknown.tool", "unknown"), OperationClass::Sensitive);
}

TEST(PermissionManagerTest, AddRemovePolicy) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    PermissionPolicy policy;
    policy.toolName = "custom.tool";
    policy.classification = OperationClass::Sensitive;
    policy.defaultDecision = PermissionDecision::RequireConfirmation;

    ASSERT_TRUE(pm.addPolicy(policy).ok());

    auto retrieved = pm.getPolicy("custom.tool");
    ASSERT_TRUE(retrieved.ok());
    EXPECT_EQ(retrieved.value().toolName, "custom.tool");
    EXPECT_EQ(retrieved.value().classification, OperationClass::Sensitive);

    ASSERT_TRUE(pm.removePolicy("custom.tool").ok());
    auto notFound = pm.getPolicy("custom.tool");
    EXPECT_FALSE(notFound.ok());
}

TEST(PermissionManagerTest, EnforcesPerUserAuthorizationRateLimit) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    PermissionPolicy policy;
    policy.toolName = "test.rate_limited";
    policy.classification = OperationClass::ReadOnly;
    policy.defaultDecision = PermissionDecision::Allow;
    policy.rateLimitPerMinute = 2;
    ASSERT_TRUE(pm.addPolicy(policy).ok());

    AuthorizationRequest request;
    request.requestId = "rate-limit";
    request.toolName = policy.toolName;
    request.userId = "test-user";
    request.operation = "read";

    auto first = pm.authorize(request);
    auto second = pm.authorize(request);
    auto third = pm.authorize(request);

    ASSERT_TRUE(first.ok());
    ASSERT_TRUE(second.ok());
    ASSERT_TRUE(third.ok());
    EXPECT_EQ(first.value().decision, PermissionDecision::Allow);
    EXPECT_EQ(second.value().decision, PermissionDecision::Allow);
    EXPECT_EQ(third.value().decision, PermissionDecision::Deny);
    EXPECT_EQ(third.value().reason, "authorization rate limit exceeded");
}

TEST(PermissionManagerTest, ExplicitApprovalCannotBeOverriddenByAllowDecision) {
    PermissionManager pm;
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(pm.initialize(config).ok());

    PermissionPolicy policy;
    policy.toolName = "test.explicit_approval";
    policy.classification = OperationClass::Destructive;
    policy.defaultDecision = PermissionDecision::Allow;
    policy.requireExplicitApproval = true;
    ASSERT_TRUE(pm.addPolicy(policy).ok());

    AuthorizationRequest request;
    request.requestId = "explicit-approval";
    request.toolName = policy.toolName;
    request.userId = "test-user";
    request.operation = "delete";

    auto result = pm.authorize(request);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value().decision, PermissionDecision::RequireConfirmation);
    EXPECT_TRUE(result.value().requiresConfirmation);
}

TEST(PermissionManagerTest, RejectsMalformedPolicyConfiguration) {
    auto config = std::make_shared<Config>();
    ASSERT_TRUE(config->set("security.policies", nlohmann::json::array()).ok());

    PermissionManager pm;
    auto result = pm.initialize(config);
    EXPECT_FALSE(result.ok());
}


TEST(PermissionManagerTest, RejectsConfigurationThatWeakensPrivilegedBuiltInPolicy) {
    auto config = std::make_shared<Config>();
    nlohmann::json policies = {
        {"application.install", {
            {"classification", static_cast<int>(OperationClass::Privileged)},
            {"defaultDecision", static_cast<int>(PermissionDecision::Allow)},
            {"requireExplicitApproval", false}
        }}
    };
    ASSERT_TRUE(config->set("security.policies", policies).ok());

    PermissionManager pm;
    auto initialized = pm.initialize(config);
    EXPECT_FALSE(initialized.ok());
    EXPECT_EQ(initialized.error().category(), ErrorCategory::Permission);
}

TEST(PermissionManagerTest, RuntimePolicyApiCannotWeakenOrRemoveBuiltInPolicy) {
    PermissionManager pm;
    ASSERT_TRUE(pm.initialize(nullptr).ok());

    PermissionPolicy weakened;
    weakened.toolName = "service.stop";
    weakened.classification = OperationClass::ReadOnly;
    weakened.defaultDecision = PermissionDecision::Allow;
    EXPECT_FALSE(pm.addPolicy(weakened).ok());
    EXPECT_FALSE(pm.removePolicy("service.stop").ok());

    auto policy = pm.getPolicy("service.stop");
    ASSERT_TRUE(policy.ok());
    EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireElevation);
}


TEST(PermissionManagerTest, RejectsInvalidRuntimePolicyValues) {
    PermissionManager pm;
    ASSERT_TRUE(pm.initialize(nullptr).ok());

    PermissionPolicy emptyName;
    emptyName.classification = OperationClass::ReadOnly;
    emptyName.defaultDecision = PermissionDecision::Allow;
    EXPECT_FALSE(pm.addPolicy(emptyName).ok());

    PermissionPolicy invalidEnum;
    invalidEnum.toolName = "custom.invalid";
    invalidEnum.classification = static_cast<OperationClass>(99);
    invalidEnum.defaultDecision = PermissionDecision::Allow;
    EXPECT_FALSE(pm.addPolicy(invalidEnum).ok());

    PermissionPolicy negativeLimit;
    negativeLimit.toolName = "custom.negative-limit";
    negativeLimit.classification = OperationClass::ReadOnly;
    negativeLimit.defaultDecision = PermissionDecision::Allow;
    negativeLimit.rateLimitPerMinute = -1;
    EXPECT_FALSE(pm.addPolicy(negativeLimit).ok());

    PermissionPolicy emptyIdentity;
    emptyIdentity.toolName = "custom.empty-identity";
    emptyIdentity.classification = OperationClass::Sensitive;
    emptyIdentity.defaultDecision = PermissionDecision::Deny;
    emptyIdentity.allowedUsers = {""};
    EXPECT_FALSE(pm.addPolicy(emptyIdentity).ok());
}


TEST(PermissionManagerTest, FilesystemMutationsRequireElevationAndExplicitApproval) {
    PermissionManager pm;
    ASSERT_TRUE(pm.initialize(nullptr).ok());
    for (const auto* operation : {"filesystem.write", "filesystem.copy", "filesystem.move",
                                  "filesystem.mkdir", "filesystem.delete"}) {
        auto policy = pm.getPolicy(operation);
        ASSERT_TRUE(policy.ok()) << operation;
        EXPECT_EQ(policy.value().classification, OperationClass::Privileged);
        EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireElevation);
        EXPECT_TRUE(policy.value().requireExplicitApproval);
    }
}

TEST(PermissionManagerTest, PowerStateChangesRequireElevationAndExplicitApproval) {
    PermissionManager pm;
    ASSERT_TRUE(pm.initialize(nullptr).ok());
    for (const auto* operation : {"power.suspend", "power.hibernate", "power.shutdown", "power.reboot"}) {
        auto policy = pm.getPolicy(operation);
        ASSERT_TRUE(policy.ok()) << operation;
        EXPECT_EQ(policy.value().classification, OperationClass::Privileged);
        EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireElevation);
        EXPECT_TRUE(policy.value().requireExplicitApproval);
    }
}


TEST(PermissionManagerTest, ProcessAndApplicationTerminationRequireElevation) {
    PermissionManager pm;
    ASSERT_TRUE(pm.initialize(nullptr).ok());
    for (const auto* operation : {"process.terminate", "process.kill", "application.terminate"}) {
        auto policy = pm.getPolicy(operation);
        ASSERT_TRUE(policy.ok()) << operation;
        EXPECT_EQ(policy.value().classification, OperationClass::Privileged);
        EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireElevation);
        EXPECT_TRUE(policy.value().requireExplicitApproval);
    }
}

TEST(PermissionManagerTest, NetworkConfigurationChangesRequireElevationAndExplicitApproval) {
    PermissionManager pm;
    ASSERT_TRUE(pm.initialize(nullptr).ok());
    for (const auto* operation : {"network.interface.up", "network.interface.down",
                                  "network.static_ip", "network.dhcp", "network.dns"}) {
        auto policy = pm.getPolicy(operation);
        ASSERT_TRUE(policy.ok()) << operation;
        EXPECT_EQ(policy.value().classification, OperationClass::Privileged);
        EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireElevation);
        EXPECT_TRUE(policy.value().requireExplicitApproval);
    }
}


TEST(PermissionManagerTest, ApplicationAndProcessLaunchRequireHumanConfirmation) {
    PermissionManager pm;
    ASSERT_TRUE(pm.initialize(nullptr).ok());

    for (const auto* operation : {"process.start", "application.launch"}) {
        auto policy = pm.getPolicy(operation);
        ASSERT_TRUE(policy.ok()) << operation;
        EXPECT_EQ(policy.value().defaultDecision, PermissionDecision::RequireConfirmation);

        AuthorizationRequest request;
        request.requestId = std::string("launch-") + operation;
        request.toolName = operation;
        request.userId = "1000";
        request.operation = operation;
        request.timestamp = std::chrono::system_clock::now();

        auto decision = pm.authorize(request);
        ASSERT_TRUE(decision.ok()) << operation;
        EXPECT_EQ(decision.value().decision, PermissionDecision::RequireConfirmation);
        EXPECT_TRUE(decision.value().requiresConfirmation);
    }
}
