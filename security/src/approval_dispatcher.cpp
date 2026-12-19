#include "smithos/security/approval_dispatcher.hpp"

#include "smithos/security/approval_request_factory.hpp"

namespace smithos::security {
namespace {
smithos::core::SmithError dispatcherError(
    smithos::core::ErrorCategory category, const std::string& message) {
    return smithos::core::SmithError(category, 0, message);
}
}

ApprovalDispatcher::ApprovalDispatcher(ApprovalManager& manager, ApprovalExecutionGate& gate)
    : manager_(manager), gate_(gate) {}

void ApprovalDispatcher::purgeExpiredLocked(
    std::chrono::system_clock::time_point now) {
    for (auto it = requests_.begin(); it != requests_.end();) {
        if (now >= it->second.expiresAt) it = requests_.erase(it);
        else ++it;
    }
}

smithos::core::Result<void> ApprovalDispatcher::registerOperation(
    const std::string& operation, Executor executor) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;

    if (operation.empty() || !executor) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "trusted operation registration requires a name and executor"));
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (executors_.find(operation) != executors_.end() ||
        contextExecutors_.find(operation) != contextExecutors_.end()) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "trusted operation is already registered: " + operation));
    }
    executors_.emplace(operation, std::move(executor));
    return {};
}

smithos::core::Result<void> ApprovalDispatcher::registerContextOperation(
    const std::string& operation, ContextExecutor executor) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;
    if (operation.empty() || !executor) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "trusted context operation registration requires a name and executor"));
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (executors_.find(operation) != executors_.end() ||
        contextExecutors_.find(operation) != contextExecutors_.end()) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "trusted operation is already registered: " + operation));
    }
    contextExecutors_.emplace(operation, std::move(executor));
    return {};
}

smithos::core::Result<std::string> ApprovalDispatcher::request(
    const smithos::ipc::DBusCallContext& verifiedRequester,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime) {
    auto principal = verifiedRequester.verifiedPrincipal();
    if (!principal.ok()) return principal.error();

    // The dispatch layer must bind the caller to a kernel-derived process
    // incarnation. Re-read it here, but never replace the earlier observation:
    // doing so could silently bind a stale D-Bus context to a recycled PID.
    if (!verifiedRequester.hasUnixUser || !verifiedRequester.hasUnixProcess ||
        verifiedRequester.processId <= 1 || verifiedRequester.userId == 0 ||
        verifiedRequester.processStartTimeTicks == 0) {
        return dispatcherError(smithos::core::ErrorCategory::Permission,
            "approval request requires a verified caller process incarnation");
    }
    auto processStart = smithos::ipc::getProcessStartTimeTicks(
        static_cast<pid_t>(verifiedRequester.processId),
        static_cast<uid_t>(verifiedRequester.userId));
    if (!processStart.ok() ||
        processStart.value() != verifiedRequester.processStartTimeTicks) {
        return dispatcherError(smithos::core::ErrorCategory::Permission,
            "approval requester process incarnation is no longer current");
    }

    auto requestId = request(principal.value(), operation, arguments, lifetime);
    if (!requestId.ok()) return requestId.error();
    std::lock_guard<std::mutex> lock(mutex_);
    const auto pending = requests_.find(requestId.value());
    if (pending == requests_.end()) {
        return dispatcherError(smithos::core::ErrorCategory::Service,
            "approval request disappeared before requester context could be bound");
    }
    auto capturedContext = verifiedRequester;
    // Preserve the exact incarnation captured by D-Bus; equality was checked above.
    pending->second.requesterContext = std::move(capturedContext);
    return requestId.value();
}

smithos::core::Result<std::string> ApprovalDispatcher::request(
    const std::string& trustedRequesterPrincipal,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;

    auto request = ApprovalRequestFactory::fromTypedCall(
        trustedRequesterPrincipal, operation, arguments, lifetime);
    if (!request.ok()) return request.error();

    // Keep capacity check, manager insertion, and dispatcher insertion under
    // one lock so concurrent requests cannot create untracked approvals.
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::system_clock::now();
    purgeExpiredLocked(now);
    manager_.purgeExpired();

    if (executors_.find(operation) == executors_.end() &&
        contextExecutors_.find(operation) == contextExecutors_.end()) {
        return Result<std::string>(dispatcherError(ErrorCategory::NotFound,
            "no trusted executor is registered for operation: " + operation));
    }

    constexpr std::size_t kMaximumStoredExecutions = 500;
    if (requests_.size() >= kMaximumStoredExecutions) {
        return Result<std::string>(dispatcherError(ErrorCategory::Service,
            "approval execution capacity is full; wait for pending requests to expire"));
    }

    auto id = manager_.requestApproval(request.value());
    if (!id.ok()) return id.error();

    requests_.emplace(id.value(), PendingExecution{
        request.value(), arguments, std::nullopt, now + request.value().lifetime});
    return id.value();
}

smithos::core::Result<void> ApprovalDispatcher::execute(
    const std::string& requestId,
    const std::string& trustedRequesterPrincipal,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& exactArguments,
    const std::string& auditUserId) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;

    if (requestId.empty() || trustedRequesterPrincipal.empty() ||
        operation.empty() || auditUserId.empty()) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "approved dispatch requires request ID, trusted requester, operation, and audit identity"));
    }

    Executor executor;
    ContextExecutor contextExecutor;
    std::optional<smithos::ipc::DBusCallContext> requesterContext;
    ApprovalRequest originalRequest;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        purgeExpiredLocked(std::chrono::system_clock::now());
        const auto pending = requests_.find(requestId);
        if (pending == requests_.end()) {
            return Result<void>(dispatcherError(ErrorCategory::NotFound,
                "approval request is unknown to this dispatcher"));
        }
        if (pending->second.request.requesterPrincipal != trustedRequesterPrincipal ||
            pending->second.request.operation != operation ||
            pending->second.arguments != exactArguments) {
            return Result<void>(dispatcherError(ErrorCategory::Permission,
                "approved dispatch does not match the original requester, operation, or arguments"));
        }
        const auto registered = executors_.find(operation);
        const auto contextRegistered = contextExecutors_.find(operation);
        if (registered == executors_.end() && contextRegistered == contextExecutors_.end()) {
            return Result<void>(dispatcherError(ErrorCategory::NotFound,
                "trusted executor is no longer registered for operation: " + operation));
        }
        originalRequest = pending->second.request;
        requesterContext = pending->second.requesterContext;
        if (contextRegistered != contextExecutors_.end()) {
            if (!requesterContext) {
                return Result<void>(dispatcherError(ErrorCategory::Permission,
                    "context-aware approved operation has no verified original requester context"));
            }
            contextExecutor = contextRegistered->second;
        } else {
            executor = registered->second;
        }
    }

    // ApprovalExecutionGate consumes the one-time approval before invoking
    // the executor. Track that boundary explicitly: executor failure must not
    // leave a stale dispatcher entry that can be retried or accumulate forever.
    // A failed preflight audit or failed consume does not invoke this callback,
    // so the pending dispatcher entry remains available when appropriate.
    bool executorInvoked = false;
    auto result = gate_.execute(requestId, originalRequest, auditUserId, [&]() {
        executorInvoked = true;
        if (contextExecutor) return contextExecutor(*requesterContext, exactArguments, requestId);
        return executor(exactArguments);
    });
    if (executorInvoked) {
        std::lock_guard<std::mutex> lock(mutex_);
        requests_.erase(requestId);
    }
    return result;
}

smithos::core::Result<void> ApprovalDispatcher::executeStored(
    const std::string& requestId,
    const std::string& trustedRequesterPrincipal,
    const std::string& auditUserId) {
    std::string operation;
    std::vector<smithos::ipc::DBusValue> arguments;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        purgeExpiredLocked(std::chrono::system_clock::now());
        const auto pending = requests_.find(requestId);
        if (pending == requests_.end()) {
            return smithos::core::Result<void>(dispatcherError(
                smithos::core::ErrorCategory::NotFound,
                "approval request is unknown to this dispatcher"));
        }
        if (pending->second.request.requesterPrincipal != trustedRequesterPrincipal) {
            return smithos::core::Result<void>(dispatcherError(
                smithos::core::ErrorCategory::Permission,
                "approval request belongs to a different requester"));
        }
        operation = pending->second.request.operation;
        arguments = pending->second.arguments;
    }

    return execute(requestId, trustedRequesterPrincipal, operation, arguments, auditUserId);
}

} // namespace smithos::security
