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

void ApprovalDispatcher::setExecutionFailureObserver(ExecutionFailureObserver observer) {
    std::lock_guard<std::mutex> lock(mutex_);
    executionFailureObserver_ = std::move(observer);
}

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
        contextExecutors_.find(operation) != contextExecutors_.end() ||
        contextResultExecutors_.find(operation) != contextResultExecutors_.end()) {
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
        contextExecutors_.find(operation) != contextExecutors_.end() ||
        contextResultExecutors_.find(operation) != contextResultExecutors_.end()) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "trusted operation is already registered: " + operation));
    }
    contextExecutors_.emplace(operation, std::move(executor));
    return {};
}

smithos::core::Result<void> ApprovalDispatcher::registerContextResultOperation(
    const std::string& operation, ContextResultExecutor executor) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;
    if (operation.empty() || !executor) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "trusted result operation registration requires a name and executor"));
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (executors_.find(operation) != executors_.end() ||
        contextExecutors_.find(operation) != contextExecutors_.end() ||
        contextResultExecutors_.find(operation) != contextResultExecutors_.end()) {
        return Result<void>(dispatcherError(ErrorCategory::InvalidArgument,
            "trusted operation is already registered: " + operation));
    }
    contextResultExecutors_.emplace(operation, std::move(executor));
    return {};
}

smithos::core::Result<std::string> ApprovalDispatcher::request(
    const smithos::ipc::DBusCallContext& verifiedRequester,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime) {
    auto principal = verifiedRequester.verifiedPrincipal();
    if (!principal.ok()) return principal.error();

    // Bind the original D-Bus observation to the pending request in the same
    // critical section that publishes the request. Never refresh and replace
    // the observed start-time: that could bind a recycled PID.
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

    return requestInternal(principal.value(), operation, arguments, lifetime,
        verifiedRequester);
}

smithos::core::Result<std::string> ApprovalDispatcher::request(
    const std::string& trustedRequesterPrincipal,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime) {
    return requestInternal(trustedRequesterPrincipal, operation, arguments,
        lifetime, std::nullopt);
}

smithos::core::Result<std::string> ApprovalDispatcher::requestInternal(
    const std::string& trustedRequesterPrincipal,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime,
    std::optional<smithos::ipc::DBusCallContext> requesterContext) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;

    auto request = ApprovalRequestFactory::fromTypedCall(
        trustedRequesterPrincipal, operation, arguments, lifetime);
    if (!request.ok()) return request.error();

    // Capacity check, approval insertion, and publication of the immutable
    // caller context are atomic with respect to executeStored().
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::system_clock::now();
    purgeExpiredLocked(now);

    if (executors_.find(operation) == executors_.end() &&
        contextExecutors_.find(operation) == contextExecutors_.end() &&
        contextResultExecutors_.find(operation) == contextResultExecutors_.end()) {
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
        request.value(), arguments, std::move(requesterContext),
        now + request.value().lifetime});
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
    ContextResultExecutor contextResultExecutor;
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
        const auto resultRegistered = contextResultExecutors_.find(operation);
        if (registered == executors_.end() &&
            contextRegistered == contextExecutors_.end() &&
            resultRegistered == contextResultExecutors_.end()) {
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
        } else if (resultRegistered != contextResultExecutors_.end()) {
            if (!requesterContext) {
                return Result<void>(dispatcherError(ErrorCategory::Permission,
                    "result-producing approved operation has no verified original requester context"));
            }
            contextResultExecutor = resultRegistered->second;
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
        if (contextResultExecutor) {
            auto result = contextResultExecutor(*requesterContext, exactArguments, requestId);
            if (!result.ok()) return Result<void>(result.error());
            // The legacy approval-confirmation endpoint is intentionally void.
            // It still dispatches the operation through the same gate, while
            // trusted backend callers that need the receipt use executeStoredWithResult().
            return Result<void>{};
        }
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

smithos::core::Result<bool> ApprovalDispatcher::storedExecutionHasResult(
    const std::string& requestId,
    const std::string& trustedRequesterPrincipal) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;
    if (requestId.empty() || trustedRequesterPrincipal.empty()) {
        return Result<bool>(dispatcherError(ErrorCategory::InvalidArgument,
            "stored execution inspection requires request ID and trusted requester"));
    }

    std::lock_guard<std::mutex> lock(mutex_);
    purgeExpiredLocked(std::chrono::system_clock::now());
    const auto pending = requests_.find(requestId);
    if (pending == requests_.end()) {
        return Result<bool>(dispatcherError(ErrorCategory::NotFound,
            "approval request is unknown to this dispatcher"));
    }
    if (pending->second.request.requesterPrincipal != trustedRequesterPrincipal) {
        return Result<bool>(dispatcherError(ErrorCategory::Permission,
            "approval request belongs to a different requester"));
    }
    return contextResultExecutors_.find(pending->second.request.operation) !=
        contextResultExecutors_.end();
}

smithos::core::Result<std::optional<std::vector<smithos::ipc::DBusValue>>>
ApprovalDispatcher::executeStoredWithOptionalResult(
    const std::string& requestId,
    const std::string& trustedRequesterPrincipal,
    const std::string& auditUserId) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;
    if (requestId.empty() || trustedRequesterPrincipal.empty() || auditUserId.empty()) {
        return Result<std::optional<std::vector<smithos::ipc::DBusValue>>>(dispatcherError(
            ErrorCategory::InvalidArgument,
            "stored dispatch requires request ID, trusted requester, and audit identity"));
    }

    Executor executor;
    ContextExecutor contextExecutor;
    ContextResultExecutor resultExecutor;
    std::optional<smithos::ipc::DBusCallContext> requesterContext;
    ApprovalRequest originalRequest;
    std::vector<smithos::ipc::DBusValue> arguments;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        purgeExpiredLocked(std::chrono::system_clock::now());
        const auto pending = requests_.find(requestId);
        if (pending == requests_.end()) {
            return Result<std::optional<std::vector<smithos::ipc::DBusValue>>>(dispatcherError(
                ErrorCategory::NotFound, "approval request is unknown to this dispatcher"));
        }
        if (pending->second.request.requesterPrincipal != trustedRequesterPrincipal) {
            return Result<std::optional<std::vector<smithos::ipc::DBusValue>>>(dispatcherError(
                ErrorCategory::Permission, "approval request belongs to a different requester"));
        }
        const auto operation = pending->second.request.operation;
        if (const auto plainFound = executors_.find(operation);
            plainFound != executors_.end()) {
            executor = plainFound->second;
        } else if (const auto contextFound = contextExecutors_.find(operation);
                   contextFound != contextExecutors_.end()) {
            contextExecutor = contextFound->second;
        } else if (const auto resultFound = contextResultExecutors_.find(operation);
                   resultFound != contextResultExecutors_.end()) {
            resultExecutor = resultFound->second;
        } else {
            return Result<std::optional<std::vector<smithos::ipc::DBusValue>>>(dispatcherError(
                ErrorCategory::NotFound, "trusted executor is no longer registered for operation: " + operation));
        }
        if ((contextExecutor || resultExecutor) && !pending->second.requesterContext) {
            return Result<std::optional<std::vector<smithos::ipc::DBusValue>>>(dispatcherError(
                ErrorCategory::Permission,
                "context-aware approved operation has no verified original requester context"));
        }
        requesterContext = pending->second.requesterContext;
        originalRequest = pending->second.request;
        arguments = pending->second.arguments;
    }

    bool executorInvoked = false;
    std::optional<std::vector<smithos::ipc::DBusValue>> receipt;
    auto gated = gate_.execute(requestId, originalRequest, auditUserId, [&]() -> Result<void> {
        executorInvoked = true;
        if (resultExecutor) {
            auto value = resultExecutor(*requesterContext, arguments, requestId);
            if (!value.ok()) return Result<void>(value.error());
            receipt = std::move(value.value());
            return {};
        }
        if (contextExecutor) return contextExecutor(*requesterContext, arguments, requestId);
        return executor(arguments);
    });
    if (executorInvoked) {
        std::lock_guard<std::mutex> lock(mutex_);
        requests_.erase(requestId);
    }
    if (!gated.ok()) {
        if (executorInvoked) {
            ExecutionFailureObserver observer;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                observer = executionFailureObserver_;
            }
            if (observer) {
                auto reconciled = observer(originalRequest.operation, requestId, gated.error().message());
                if (!reconciled.ok()) {
                    return dispatcherError(ErrorCategory::Service,
                        "approved executor failed and execution failure reconciliation also failed: " +
                        reconciled.error().message());
                }
            }
        }
        return gated.error();
    }
    return receipt;
}

smithos::core::Result<std::vector<smithos::ipc::DBusValue>>
ApprovalDispatcher::executeStoredWithResult(
    const std::string& requestId,
    const std::string& trustedRequesterPrincipal,
    const std::string& auditUserId) {
    using smithos::core::ErrorCategory;
    using smithos::core::Result;
    if (requestId.empty() || trustedRequesterPrincipal.empty() || auditUserId.empty()) {
        return Result<std::vector<smithos::ipc::DBusValue>>(dispatcherError(
            ErrorCategory::InvalidArgument,
            "result dispatch requires request ID, trusted requester, and audit identity"));
    }

    ContextResultExecutor executor;
    std::optional<smithos::ipc::DBusCallContext> requesterContext;
    ApprovalRequest originalRequest;
    std::vector<smithos::ipc::DBusValue> arguments;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        purgeExpiredLocked(std::chrono::system_clock::now());
        const auto pending = requests_.find(requestId);
        if (pending == requests_.end()) {
            return Result<std::vector<smithos::ipc::DBusValue>>(dispatcherError(
                ErrorCategory::NotFound, "approval request is unknown to this dispatcher"));
        }
        if (pending->second.request.requesterPrincipal != trustedRequesterPrincipal) {
            return Result<std::vector<smithos::ipc::DBusValue>>(dispatcherError(
                ErrorCategory::Permission, "approval request belongs to a different requester"));
        }
        const auto registered = contextResultExecutors_.find(pending->second.request.operation);
        if (registered == contextResultExecutors_.end()) {
            return Result<std::vector<smithos::ipc::DBusValue>>(dispatcherError(
                ErrorCategory::InvalidArgument,
                "approved operation does not provide a typed execution result"));
        }
        if (!pending->second.requesterContext) {
            return Result<std::vector<smithos::ipc::DBusValue>>(dispatcherError(
                ErrorCategory::Permission,
                "result-producing operation has no verified original requester context"));
        }
        executor = registered->second;
        requesterContext = pending->second.requesterContext;
        originalRequest = pending->second.request;
        arguments = pending->second.arguments;
    }

    bool executorInvoked = false;
    std::optional<std::vector<smithos::ipc::DBusValue>> executionResult;
    auto gated = gate_.execute(requestId, originalRequest, auditUserId, [&]() -> Result<void> {
        executorInvoked = true;
        auto value = executor(*requesterContext, arguments, requestId);
        if (!value.ok()) return Result<void>(value.error());
        executionResult = std::move(value.value());
        return {};
    });
    if (executorInvoked) {
        std::lock_guard<std::mutex> lock(mutex_);
        requests_.erase(requestId);
    }
    if (!gated.ok()) return gated.error();
    if (!executionResult) {
        return Result<std::vector<smithos::ipc::DBusValue>>(dispatcherError(
            ErrorCategory::Service, "approved executor completed without publishing its result"));
    }
    return std::move(*executionResult);
}

} // namespace smithos::security
