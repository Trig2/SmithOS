#include <gtest/gtest.h>

#include <atomic>

#include <thread>
#include <unistd.h>

#include "smithos/security/approval_dispatcher.hpp"
#include "smithos/security/approval_broker.hpp"

using namespace smithos::security;

namespace {
class OtherUserDispatcherAuthenticator final : public ApprovalAuthenticator {
public:
    smithos::core::Result<std::string> authenticate(
        const smithos::ipc::DBusCallContext&, const ApprovalSummary&, bool) override {
        return std::string("human:uid:1001");
    }
};

class DispatcherAuthenticator final : public ApprovalAuthenticator {
public:
    smithos::core::Result<std::string> authenticate(
        const smithos::ipc::DBusCallContext&, const ApprovalSummary&, bool) override {
        return std::string("human:uid:1000");
    }
};
}

TEST(ApprovalDispatcherTest, ExecutesRegisteredTrustedOperationOnlyAfterApproval) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    DispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    int executions = 0;
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [&](const std::vector<smithos::ipc::DBusValue>& args) {
            ++executions;
            EXPECT_EQ(args.size(), 1u);
            EXPECT_EQ(std::get<std::string>(args.at(0)), "/tmp/example");
            return smithos::core::Result<void>{};
        }).ok());

    const std::vector<smithos::ipc::DBusValue> args{std::string("/tmp/example")};
    auto id = dispatcher.request("smithos-ai:session-1", "filesystem.delete", args);
    ASSERT_TRUE(id.ok());
    EXPECT_FALSE(dispatcher.execute(id.value(), "smithos-ai:session-1",
        "filesystem.delete", args, "1000").ok());
    EXPECT_EQ(executions, 0);

    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1000;
    approver.hasUnixUser = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    EXPECT_TRUE(dispatcher.execute(id.value(), "smithos-ai:session-1",
        "filesystem.delete", args, "1000").ok());
    EXPECT_EQ(executions, 1);
    EXPECT_FALSE(dispatcher.execute(id.value(), "smithos-ai:session-1",
        "filesystem.delete", args, "1000").ok());
    EXPECT_EQ(executions, 1);
}

TEST(ApprovalDispatcherTest, RejectsUnregisteredAndDuplicateOperations) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);

    EXPECT_FALSE(dispatcher.request("smithos-ai", "unknown.operation", {}).ok());
    EXPECT_FALSE(dispatcher.registerOperation("operation", {}).ok());
    auto executor = [](const std::vector<smithos::ipc::DBusValue>&) {
        return smithos::core::Result<void>{};
    };
    ASSERT_TRUE(dispatcher.registerOperation("operation", executor).ok());
    EXPECT_FALSE(dispatcher.registerOperation("operation", executor).ok());
}

TEST(ApprovalDispatcherTest, RejectsChangedIdentityOperationOrArguments) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    int executions = 0;
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [&](const std::vector<smithos::ipc::DBusValue>&) {
            ++executions;
            return smithos::core::Result<void>{};
        }).ok());
    const std::vector<smithos::ipc::DBusValue> args{std::string("/tmp/a")};
    auto id = dispatcher.request("smithos-ai", "filesystem.delete", args);
    ASSERT_TRUE(id.ok());

    EXPECT_FALSE(dispatcher.execute(id.value(), "other-principal",
        "filesystem.delete", args, "1000").ok());
    EXPECT_FALSE(dispatcher.execute(id.value(), "smithos-ai",
        "filesystem.delete", {std::string("/tmp/b")}, "1000").ok());
    EXPECT_FALSE(dispatcher.execute(id.value(), "smithos-ai",
        "other.operation", args, "1000").ok());
    EXPECT_EQ(executions, 0);
}

TEST(ApprovalDispatcherTest, ExecutesStoredArgumentsWithoutClientReplacement) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    DispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    int executions = 0;
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [&](const std::vector<smithos::ipc::DBusValue>& args) {
            ++executions;
            EXPECT_EQ(args.size(), 2u);
            if (args.size() != 2) {
                return smithos::core::Result<void>(smithos::core::SmithError(
                    smithos::core::ErrorCategory::InvalidArgument, 0,
                    "filesystem.delete test executor received an invalid argument count"));
            }
            EXPECT_EQ(std::get<std::string>(args[0]), "/tmp/approved-target");
            EXPECT_TRUE(std::get<bool>(args[1]));
            return smithos::core::Result<void>{};
        }).ok());

    const std::string requester = "dbus-sender::1.42|unix-user:1000";
    const std::vector<smithos::ipc::DBusValue> original{
        std::string("/tmp/approved-target"), true};
    auto id = dispatcher.request(requester, "filesystem.delete", original);
    ASSERT_TRUE(id.ok());

    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1000;
    approver.hasUnixUser = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    ASSERT_TRUE(dispatcher.executeStored(id.value(), requester, "1000").ok());
    EXPECT_EQ(executions, 1);
    EXPECT_FALSE(dispatcher.executeStored(id.value(), requester, "1000").ok());
    EXPECT_EQ(executions, 1);
}

TEST(ApprovalDispatcherTest, RemovesConsumedRequestWhenTrustedExecutorFails) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    DispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    int executions = 0;
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [&](const std::vector<smithos::ipc::DBusValue>&) {
            ++executions;
            return smithos::core::Result<void>(smithos::core::SmithError(
                smithos::core::ErrorCategory::Io, 0, "simulated filesystem failure"));
        }).ok());

    const std::string requester = "trusted-requester";
    auto id = dispatcher.request(requester, "filesystem.delete",
        {std::string("/tmp/failing-target"), false});
    ASSERT_TRUE(id.ok());

    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1000;
    approver.hasUnixUser = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    auto execution = dispatcher.executeStored(id.value(), requester, "1000");
    ASSERT_FALSE(execution.ok());
    EXPECT_EQ(execution.error().message(), "simulated filesystem failure");
    EXPECT_EQ(executions, 1);

    auto replay = dispatcher.executeStored(id.value(), requester, "1000");
    ASSERT_FALSE(replay.ok());
    EXPECT_EQ(replay.error().message(), "approval request is unknown to this dispatcher");
    EXPECT_EQ(executions, 1);
}

TEST(ApprovalDispatcherTest, StoredExecutionRejectsDifferentRequester) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [](const std::vector<smithos::ipc::DBusValue>&) {
            return smithos::core::Result<void>{};
        }).ok());

    auto id = dispatcher.request("dbus-sender::1.42|unix-user:1000",
        "filesystem.delete", {std::string("/tmp/target"), false});
    ASSERT_TRUE(id.ok());
    EXPECT_FALSE(dispatcher.executeStored(id.value(),
        "dbus-sender::1.99|unix-user:1000", "1000").ok());
}


TEST(ApprovalDispatcherTest, ExpiredExecutionRecordsArePrunedOnNewRequests) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [](const std::vector<smithos::ipc::DBusValue>&) {
            return smithos::core::Result<void>{};
        }).ok());

    auto expired = dispatcher.request("requester-one", "filesystem.delete",
        {std::string("/tmp/expired")}, std::chrono::seconds{1});
    ASSERT_TRUE(expired.ok());
    std::this_thread::sleep_for(std::chrono::milliseconds{1100});

    auto live = dispatcher.request("requester-two", "filesystem.delete",
        {std::string("/tmp/live")}, std::chrono::seconds{30});
    ASSERT_TRUE(live.ok());

    auto staleExecution = dispatcher.executeStored(expired.value(), "requester-one", "1000");
    ASSERT_FALSE(staleExecution.ok());
    EXPECT_EQ(staleExecution.error().category(), smithos::core::ErrorCategory::NotFound);
}


TEST(ApprovalDispatcherTest, ContextExecutorReceivesOriginalVerifiedRequesterNotApprover) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    OtherUserDispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    smithos::ipc::DBusCallContext captured;
    std::string expectedApprovalId;
    ASSERT_TRUE(dispatcher.registerContextOperation("application.launch",
        [&](const smithos::ipc::DBusCallContext& requester,
            const std::vector<smithos::ipc::DBusValue>& args,
            const std::string& approvalRequestId) {
            captured = requester;
            EXPECT_EQ(approvalRequestId, expectedApprovalId);
            EXPECT_EQ(args.size(), 1u);
            EXPECT_EQ(std::get<std::string>(args.at(0)), "org.example.App");
            return smithos::core::Result<void>{};
        }).ok());

    smithos::ipc::DBusCallContext requester;
    requester.sender = ":1.42";
    requester.userId = static_cast<uint32_t>(geteuid());
    requester.processId = static_cast<uint32_t>(getpid());
    requester.hasUnixUser = true;
    requester.hasUnixProcess = true;
    auto requesterStart = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(requester.processId),
        static_cast<uid_t>(requester.userId));
    ASSERT_TRUE(requesterStart.ok());
    requester.processStartTimeTicks = requesterStart.value();
    const std::vector<smithos::ipc::DBusValue> args{std::string("org.example.App")};
    auto id = dispatcher.request(requester, "application.launch", args);
    ASSERT_TRUE(id.ok());
    expectedApprovalId = id.value();

    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1001;
    approver.processId = static_cast<uint32_t>(getpid() + 1);
    approver.hasUnixUser = true;
    approver.hasUnixProcess = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    auto executed = dispatcher.executeStored(id.value(),
        "dbus-sender::1.42|unix-process:" + std::to_string(requester.processId) + "|unix-user:" + std::to_string(requester.userId), "1000");
    ASSERT_TRUE(executed.ok());
    EXPECT_EQ(captured.sender, ":1.42");
    EXPECT_EQ(captured.userId, requester.userId);
    EXPECT_EQ(captured.processId, requester.processId);
    EXPECT_GT(captured.processStartTimeTicks, 0u);
    EXPECT_NE(captured.sender, approver.sender);
    EXPECT_NE(captured.processId, approver.processId);
}

TEST(ApprovalDispatcherTest, ContextExecutorRejectsRequestWithoutVerifiedContext) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    int executions = 0;
    ASSERT_TRUE(dispatcher.registerContextOperation("application.launch",
        [&](const smithos::ipc::DBusCallContext&,
            const std::vector<smithos::ipc::DBusValue>&,
            const std::string&) {
            ++executions;
            return smithos::core::Result<void>{};
        }).ok());

    auto id = dispatcher.request("legacy-unverified-requester",
        "application.launch", {std::string("org.example.App")});
    ASSERT_TRUE(id.ok());
    auto execution = dispatcher.executeStored(id.value(),
        "legacy-unverified-requester", "1000");
    EXPECT_FALSE(execution.ok());
    EXPECT_EQ(executions, 0);
}


TEST(ApprovalDispatcherTest, LegacyConfirmationDispatchesContextResultExecutor) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    OtherUserDispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    int executions = 0;
    ASSERT_TRUE(dispatcher.registerContextResultOperation("application.launch",
        [&](const smithos::ipc::DBusCallContext& requester,
            const std::vector<smithos::ipc::DBusValue>& args,
            const std::string& approvalRequestId) {
            ++executions;
            EXPECT_EQ(requester.sender, ":1.42");
            EXPECT_EQ(args.size(), 1u);
            EXPECT_EQ(std::get<std::string>(args.at(0)), "org.example.App");
            EXPECT_FALSE(approvalRequestId.empty());
            return smithos::core::Result<std::vector<smithos::ipc::DBusValue>>(
                std::vector<smithos::ipc::DBusValue>{uint32_t{17}});
        }).ok());

    smithos::ipc::DBusCallContext requester;
    requester.sender = ":1.42";
    requester.userId = static_cast<uint32_t>(geteuid());
    requester.processId = static_cast<uint32_t>(getpid());
    requester.hasUnixUser = true;
    requester.hasUnixProcess = true;
    auto start = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(requester.processId),
        static_cast<uid_t>(requester.userId));
    ASSERT_TRUE(start.ok());
    requester.processStartTimeTicks = start.value();

    const std::string principal =
        "dbus-sender::1.42|unix-process:" + std::to_string(requester.processId) +
        "|unix-user:" + std::to_string(requester.userId);
    auto id = dispatcher.request(requester, "application.launch",
        {std::string("org.example.App")});
    ASSERT_TRUE(id.ok());

    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1001;
    approver.processId = static_cast<uint32_t>(getpid() + 1);
    approver.hasUnixUser = true;
    approver.hasUnixProcess = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    ASSERT_TRUE(dispatcher.executeStored(id.value(), principal, "1000").ok());
    EXPECT_EQ(executions, 1);
    EXPECT_FALSE(dispatcher.executeStored(id.value(), principal, "1000").ok());
    EXPECT_EQ(executions, 1);
}


TEST(ApprovalDispatcherTest, StoredResultExecutionReturnsTrustedLaunchReceipt) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    OtherUserDispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    ASSERT_TRUE(dispatcher.registerContextResultOperation("application.launch",
        [](const smithos::ipc::DBusCallContext& requester,
           const std::vector<smithos::ipc::DBusValue>& args,
           const std::string& approvalRequestId) {
            EXPECT_EQ(requester.sender, ":1.42");
            EXPECT_EQ(args.size(), 1u);
            EXPECT_EQ(std::get<std::string>(args.at(0)), "org.example.App");
            EXPECT_FALSE(approvalRequestId.empty());
            return smithos::core::Result<std::vector<smithos::ipc::DBusValue>>(
                std::vector<smithos::ipc::DBusValue>{
                    uint32_t{23}, std::string("process-incarnation")});
        }).ok());

    smithos::ipc::DBusCallContext requester;
    requester.sender = ":1.42";
    requester.userId = static_cast<uint32_t>(geteuid());
    requester.processId = static_cast<uint32_t>(getpid());
    requester.hasUnixUser = true;
    requester.hasUnixProcess = true;
    auto start = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(requester.processId),
        static_cast<uid_t>(requester.userId));
    ASSERT_TRUE(start.ok());
    requester.processStartTimeTicks = start.value();

    const std::string principal =
        "dbus-sender::1.42|unix-process:" + std::to_string(requester.processId) +
        "|unix-user:" + std::to_string(requester.userId);
    auto id = dispatcher.request(requester, "application.launch",
        {std::string("org.example.App")});
    ASSERT_TRUE(id.ok());

    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1001;
    approver.processId = static_cast<uint32_t>(getpid() + 1);
    approver.hasUnixUser = true;
    approver.hasUnixProcess = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    auto receipt = dispatcher.executeStoredWithOptionalResult(id.value(), principal, "1000");
    ASSERT_TRUE(receipt.ok());
    ASSERT_TRUE(receipt.value().has_value());
    ASSERT_EQ(receipt.value()->size(), 2u);
    EXPECT_EQ(std::get<uint32_t>((*receipt.value())[0]), 23u);
    EXPECT_EQ(std::get<std::string>((*receipt.value())[1]), "process-incarnation");
    EXPECT_FALSE(dispatcher.executeStoredWithOptionalResult(
        id.value(), principal, "1000").ok());
}


TEST(ApprovalDispatcherTest, InspectsStoredExecutorResultTypeWithoutConsumingRequest) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);

    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [](const std::vector<smithos::ipc::DBusValue>&) {
            return smithos::core::Result<void>{};
        }).ok());
    ASSERT_TRUE(dispatcher.registerContextResultOperation("application.launch",
        [](const smithos::ipc::DBusCallContext&,
           const std::vector<smithos::ipc::DBusValue>&,
           const std::string&) {
            return smithos::core::Result<std::vector<smithos::ipc::DBusValue>>(
                std::vector<smithos::ipc::DBusValue>{uint32_t{1}});
        }).ok());

    const std::string voidRequester = "trusted-void-requester";
    auto voidId = dispatcher.request(voidRequester, "filesystem.delete",
        {std::string("/tmp/target")});
    ASSERT_TRUE(voidId.ok());
    auto voidType = dispatcher.storedExecutionHasResult(voidId.value(), voidRequester);
    ASSERT_TRUE(voidType.ok());
    EXPECT_FALSE(voidType.value());
    // Inspection must not consume the pending request.
    EXPECT_TRUE(dispatcher.storedExecutionHasResult(voidId.value(), voidRequester).ok());

    smithos::ipc::DBusCallContext requester;
    requester.sender = ":1.42";
    requester.userId = static_cast<uint32_t>(geteuid());
    requester.processId = static_cast<uint32_t>(getpid());
    requester.hasUnixUser = true;
    requester.hasUnixProcess = true;
    auto start = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(requester.processId),
        static_cast<uid_t>(requester.userId));
    ASSERT_TRUE(start.ok());
    requester.processStartTimeTicks = start.value();
    const std::string principal =
        "dbus-sender::1.42|unix-process:" + std::to_string(requester.processId) +
        "|unix-user:" + std::to_string(requester.userId);
    auto resultId = dispatcher.request(requester, "application.launch",
        {std::string("org.example.App")});
    ASSERT_TRUE(resultId.ok());

    auto resultType = dispatcher.storedExecutionHasResult(resultId.value(), principal);
    ASSERT_TRUE(resultType.ok());
    EXPECT_TRUE(resultType.value());
    EXPECT_TRUE(dispatcher.storedExecutionHasResult(resultId.value(), principal).ok());
    EXPECT_FALSE(dispatcher.storedExecutionHasResult(resultId.value(), "different-requester").ok());
}


TEST(ApprovalDispatcherTest, AtomicOptionalResultDispatchDistinguishesVoidExecutor) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    DispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);
    int executions = 0;
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [&](const std::vector<smithos::ipc::DBusValue>&) {
            ++executions;
            return smithos::core::Result<void>{};
        }).ok());
    const std::string principal = "trusted-requester";
    auto id = dispatcher.request(principal, "filesystem.delete",
        {std::string("/tmp/target")});
    ASSERT_TRUE(id.ok());
    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1000;
    approver.hasUnixUser = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    auto dispatched = dispatcher.executeStoredWithOptionalResult(
        id.value(), principal, "1000");
    ASSERT_TRUE(dispatched.ok());
    EXPECT_FALSE(dispatched.value().has_value());
    EXPECT_EQ(executions, 1);
    EXPECT_FALSE(dispatcher.executeStoredWithOptionalResult(
        id.value(), principal, "1000").ok());
    EXPECT_EQ(executions, 1);
}


TEST(ApprovalDispatcherTest, ConcurrentOptionalDispatchExecutesApprovedOperationAtMostOnce) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    DispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    std::atomic<int> executions{0};
    ASSERT_TRUE(dispatcher.registerOperation("filesystem.delete",
        [&](const std::vector<smithos::ipc::DBusValue>&) {
            ++executions;
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
            return smithos::core::Result<void>{};
        }).ok());

    const std::string principal = "concurrent-requester";
    auto id = dispatcher.request(principal, "filesystem.delete",
        {std::string("/tmp/concurrent-target")});
    ASSERT_TRUE(id.ok());
    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1000;
    approver.hasUnixUser = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    std::atomic<int> successes{0};
    auto attempt = [&] {
        auto result = dispatcher.executeStoredWithOptionalResult(
            id.value(), principal, "1000");
        if (result.ok()) ++successes;
    };
    std::thread first(attempt);
    std::thread second(attempt);
    first.join();
    second.join();

    EXPECT_EQ(executions.load(), 1);
    EXPECT_EQ(successes.load(), 1);
}


TEST(ApprovalDispatcherTest, NotifiesRuntimeWhenConsumedTypedExecutorFails) {
    ApprovalManager manager;
    AuditLogger audit;
    ASSERT_TRUE(audit.initialize(":memory:").ok());
    ApprovalExecutionGate gate(manager, audit);
    ApprovalDispatcher dispatcher(manager, gate);
    DispatcherAuthenticator authenticator;
    ApprovalBroker broker(manager, authenticator, audit);

    int executions = 0;
    int failures = 0;
    std::string observedId;
    std::string observedReason;
    dispatcher.setExecutionFailureObserver(
        [&](const std::string& operation, const std::string& requestId,
            const std::string& reason) {
            EXPECT_EQ(operation, "application.launch");
            ++failures;
            observedId = requestId;
            observedReason = reason;
            return smithos::core::Result<void>{};
        });
    ASSERT_TRUE(dispatcher.registerContextResultOperation("application.launch",
        [&](const smithos::ipc::DBusCallContext&,
            const std::vector<smithos::ipc::DBusValue>&,
            const std::string&) {
            ++executions;
            return smithos::core::Result<std::vector<smithos::ipc::DBusValue>>(
                smithos::core::SmithError(
                    smithos::core::ErrorCategory::Service, 0,
                    "isolation enforcement is unavailable"));
        }).ok());

    smithos::ipc::DBusCallContext requester;
    requester.sender = ":1.42";
    requester.userId = static_cast<uint32_t>(geteuid());
    requester.processId = static_cast<uint32_t>(getpid());
    requester.hasUnixUser = true;
    requester.hasUnixProcess = true;
    auto start = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(requester.processId),
        static_cast<uid_t>(requester.userId));
    ASSERT_TRUE(start.ok());
    requester.processStartTimeTicks = start.value();

    const std::string principal =
        "dbus-sender::1.42|unix-process:" + std::to_string(requester.processId) +
        "|unix-user:" + std::to_string(requester.userId);
    auto id = dispatcher.request(requester, "application.launch",
        {std::string("org.example.App")});
    ASSERT_TRUE(id.ok());

    smithos::ipc::DBusCallContext approver;
    approver.sender = ":1.50";
    approver.userId = 1000;
    approver.hasUnixUser = true;
    ASSERT_TRUE(broker.decide(approver, id.value(), true).ok());

    auto dispatched = dispatcher.executeStoredWithOptionalResult(
        id.value(), principal, "1000");
    ASSERT_FALSE(dispatched.ok());
    EXPECT_EQ(dispatched.error().message(), "isolation enforcement is unavailable");
    EXPECT_EQ(executions, 1);
    EXPECT_EQ(failures, 1);
    EXPECT_EQ(observedId, id.value());
    EXPECT_EQ(observedReason, "isolation enforcement is unavailable");

    EXPECT_FALSE(dispatcher.executeStoredWithOptionalResult(
        id.value(), principal, "1000").ok());
    EXPECT_EQ(executions, 1);
    EXPECT_EQ(failures, 1);
}

