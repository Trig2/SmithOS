#include <gtest/gtest.h>

#include "smithos/security/security_runtime.hpp"

using smithos::security::SecurityRuntime;
using smithos::security::ApprovalRequest;

TEST(SecurityRuntimeTest, StartsUnhealthyBeforeInitialization) {
    SecurityRuntime runtime;
    EXPECT_FALSE(runtime.isHealthy());
}

TEST(SecurityRuntimeTest, RejectsApprovalRequestsBeforeRuntimeIsRunning) {
    SecurityRuntime runtime;
    auto result = runtime.requestApproval(
        "trusted-smith-ai", "filesystem.delete", {std::string("/tmp/example")});
    EXPECT_FALSE(result.ok());
}

TEST(SecurityRuntimeTest, DoesNotExecuteWhenRuntimeIsNotRunning) {
    SecurityRuntime runtime;
    bool executed = false;
    ApprovalRequest request;
    request.requesterPrincipal = "trusted-smith-ai";
    request.operation = "filesystem.delete";

    auto result = runtime.executeApproved(
        "request-id", request, "1000",
        [&executed]() -> smithos::core::Result<void> {
            executed = true;
            return {};
        });

    EXPECT_FALSE(result.ok());
    EXPECT_FALSE(executed);
}

TEST(SecurityRuntimeTest, RejectsUnregisteredApprovedOperation) {
    SecurityRuntime runtime;
    auto result = runtime.requestApproval(
        "trusted-smith-ai", "filesystem.delete", {std::string("/tmp/example")});
    EXPECT_FALSE(result.ok());
}

TEST(SecurityRuntimeTest, AllowsTrustedRegistrationBeforeRuntimeStarts) {
    SecurityRuntime runtime;
    auto result = runtime.registerApprovedOperation("filesystem.delete",
        [](const std::vector<smithos::ipc::DBusValue>&) -> smithos::core::Result<void> {
            return {};
        });
    // Runtime is not started, so registration is permitted. Startup is
    // deliberately not simulated here because it requires a live system bus.
    EXPECT_TRUE(result.ok());
}

TEST(SecurityRuntimeTest, RejectsMissingExecutor) {
    SecurityRuntime runtime;
    ApprovalRequest request;
    auto result = runtime.executeApproved("request-id", request, "1000", {});
    EXPECT_FALSE(result.ok());
}
