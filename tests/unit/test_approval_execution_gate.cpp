#include <gtest/gtest.h>
#include <stdexcept>

#include <smithos/security/approval_execution_gate.hpp>
#include <smithos/security/approval_broker.hpp>

using namespace smithos::security;

namespace {
class GateAuthenticator final : public ApprovalAuthenticator {
public:
    smithos::core::Result<std::string> authenticate(
        const smithos::ipc::DBusCallContext&,
        const ApprovalSummary&, bool) override {
        return std::string("human:uid:1000");
    }
};

ApprovalRequest gateRequest() {
    ApprovalRequest request;
    request.requesterPrincipal = "smithos-ai";
    request.operation = "filesystem.delete";
    request.arguments = {
        {"arg0", "s:13:/tmp/approved"},
        {"arg1", "b:0"}
    };
    return request;
}

struct GateHarness {
    GateHarness() : broker(manager, authenticator, audit), gate(manager, audit) {
        if (!audit.initialize(":memory:").ok()) {\n            throw std::runtime_error("failed to initialize in-memory audit database");\n        }
        caller.sender = ":1.50";
        caller.userId = 1000;
        caller.hasUnixUser = true;
    }
    ApprovalManager manager;
    GateAuthenticator authenticator;
    AuditLogger audit;
    ApprovalBroker broker;
    ApprovalExecutionGate gate;
    smithos::ipc::DBusCallContext caller;
};
}

TEST(ApprovalExecutionGateTest, ExecutesOnlyAfterExactApprovalIsConsumed) {
    GateHarness h;
    auto request = gateRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());

    int executions = 0;
    auto result = h.gate.execute(id.value(), request, "1000", [&]() {
        ++executions;
        return smithos::core::Result<void>{};
    });
    EXPECT_TRUE(result.ok());
    EXPECT_EQ(executions, 1);
    EXPECT_FALSE(h.manager.consume(id.value(), request).ok());
}

TEST(ApprovalExecutionGateTest, DoesNotExecuteWithoutApproval) {
    GateHarness h;
    auto request = gateRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());

    int executions = 0;
    auto result = h.gate.execute(id.value(), request, "1000", [&]() {
        ++executions;
        return smithos::core::Result<void>{};
    });
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(executions, 0);
}

TEST(ApprovalExecutionGateTest, RejectsChangedArgumentsWithoutExecuting) {
    GateHarness h;
    auto request = gateRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());

    auto changed = request;
    changed.arguments["arg0"] = "s:11:/etc/shadow";
    int executions = 0;
    auto result = h.gate.execute(id.value(), changed, "1000", [&]() {
        ++executions;
        return smithos::core::Result<void>{};
    });
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(executions, 0);
    // A mismatched attempt must not destroy the valid approval.
    EXPECT_TRUE(h.gate.execute(id.value(), request, "1000", [] {
        return smithos::core::Result<void>{};
    }).ok());
}

TEST(ApprovalExecutionGateTest, ConsumesApprovalEvenWhenExecutorFails) {
    GateHarness h;
    auto request = gateRequest();
    auto id = h.manager.requestApproval(request);
    ASSERT_TRUE(id.ok());
    ASSERT_TRUE(h.broker.decide(h.caller, id.value(), true).ok());

    auto result = h.gate.execute(id.value(), request, "1000", [] {
        return smithos::core::Result<void>(smithos::core::SmithError(
            smithos::core::ErrorCategory::Io, 5, "simulated execution failure"));
    });
    EXPECT_FALSE(result.ok());
    EXPECT_FALSE(h.manager.consume(id.value(), request).ok());
}

TEST(ApprovalExecutionGateTest, FailsClosedWhenAuditLoggerIsUnavailable) {
    ApprovalManager manager;
    AuditLogger unavailableAudit;
    ApprovalExecutionGate gate(manager, unavailableAudit);
    auto request = gateRequest();
    auto id = manager.requestApproval(request);
    ASSERT_TRUE(id.ok());

    int executions = 0;
    auto result = gate.execute(id.value(), request, "1000", [&]() {
        ++executions;
        return smithos::core::Result<void>{};
    });
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(executions, 0);
    EXPECT_TRUE(manager.getPending(id.value()).ok());
}
