#include "smithos/security/security_runtime.hpp"

#include <cstdlib>
#include <filesystem>

namespace smithos::security {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

SmithError runtimeError(ErrorCategory category, const std::string& message, int code = 0) {
    return SmithError(category, code, message);
}

Result<std::filesystem::path> auditDatabasePath() {
    namespace fs = std::filesystem;
    const char* stateHome = std::getenv("XDG_STATE_HOME");
    const char* home = std::getenv("HOME");

    fs::path stateDirectory;
    if (stateHome && *stateHome) {
        stateDirectory = stateHome;
    } else if (home && *home) {
        stateDirectory = fs::path(home) / ".local" / "state";
    } else {
        return runtimeError(ErrorCategory::Database,
            "cannot determine a state directory for the approval audit log");
    }

    const fs::path directory = stateDirectory / "smithos" / "audit";
    std::error_code error;
    fs::create_directories(directory, error);
    if (error) {
        return runtimeError(ErrorCategory::Database,
            "cannot create approval audit directory: " + error.message(), error.value());
    }

    fs::permissions(directory, fs::perms::owner_all, fs::perm_options::replace, error);
    if (error) {
        return runtimeError(ErrorCategory::Database,
            "cannot secure approval audit directory: " + error.message(), error.value());
    }
    return directory / "approvals.sqlite";
}
} // namespace

SecurityRuntime::SecurityRuntime()
    : Service("security"),
      approvalService_(approvalManager_, auditLogger_, polkitAuthority_,
          [this](const smithos::ipc::DBusCallContext& caller, const std::string& requestId) {
              return executeApprovalForCaller(caller, requestId);
          },
          [this](const std::string& requestId, bool approved) -> Result<void> {
              if (decisionObserver_) return decisionObserver_(requestId, approved);
              return {};
          },
          [this](const std::string& requestId) -> Result<void> {
              if (expirationObserver_) return expirationObserver_(requestId);
              return {};
          }),
      executionGate_(approvalManager_, auditLogger_),
      approvalDispatcher_(approvalManager_, executionGate_) {}

SecurityRuntime::~SecurityRuntime() {
    shutdown();
}

Result<void> SecurityRuntime::initialize() {
    if (!auditInitialized_) {
        auto path = auditDatabasePath();
        if (!path.ok()) return Result<void>(path.error());

        auto initialized = auditLogger_.initialize(path.value().string());
        if (!initialized.ok()) {
            return Result<void>(runtimeError(ErrorCategory::Database,
                "failed to initialize mandatory approval audit log: " +
                initialized.error().message()));
        }

        std::error_code error;
        std::filesystem::permissions(path.value(),
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace, error);
        if (error) {
            auditLogger_.shutdown();
            return Result<void>(runtimeError(ErrorCategory::Database,
                "cannot secure approval audit database: " + error.message(), error.value()));
        }
        auditInitialized_ = true;
    }

    auto approvalInitialized = approvalService_.initialize();
    if (!approvalInitialized.ok()) {
        auditLogger_.shutdown();
        auditInitialized_ = false;
        return approvalInitialized;
    }

    setState(smithos::core::ServiceState::Stopped);
    return {};
}

Result<void> SecurityRuntime::start() {
    if (!auditInitialized_) {
        return Result<void>(runtimeError(ErrorCategory::Service,
            "security runtime must be initialized before start"));
    }
    auto result = approvalService_.start();
    if (!result.ok()) return result;
    setState(smithos::core::ServiceState::Running);
    return {};
}

Result<void> SecurityRuntime::stop() {
    auto result = approvalService_.stop();
    setState(result.ok() ? smithos::core::ServiceState::Stopped
                         : smithos::core::ServiceState::Failed);
    return result;
}

Result<void> SecurityRuntime::shutdown() {
    auto stopped = approvalService_.shutdown();
    if (auditInitialized_) {
        auditLogger_.shutdown();
        auditInitialized_ = false;
    }
    setState(stopped.ok() ? smithos::core::ServiceState::Stopped
                          : smithos::core::ServiceState::Failed);
    return stopped;
}

bool SecurityRuntime::isHealthy() const {
    return auditInitialized_ && approvalService_.isHealthy() &&
           state() == smithos::core::ServiceState::Running;
}

Result<void> SecurityRuntime::setApprovedExecutionResultObserver(
    ApprovedExecutionResultObserver observer) {
    if (state() == smithos::core::ServiceState::Running ||
        approvalService_.isHealthy()) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approved execution result observer must be configured before security runtime startup"));
    }
    approvedExecutionResultObserver_ = std::move(observer);
    return {};
}

Result<void> SecurityRuntime::setApprovedExecutionFailureObserver(
    ApprovalDispatcher::ExecutionFailureObserver observer) {
    if (state() == smithos::core::ServiceState::Running ||
        approvalService_.isHealthy()) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approved execution failure observer must be configured before security runtime startup"));
    }
    approvalDispatcher_.setExecutionFailureObserver(std::move(observer));
    return {};
}

Result<void> SecurityRuntime::setApprovalDecisionObserver(
    ApprovalService::DecisionObserver observer) {
    if (state() == smithos::core::ServiceState::Running ||
        approvalService_.isHealthy()) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approval decision observer must be configured before security runtime startup"));
    }
    decisionObserver_ = std::move(observer);
    return {};
}

Result<void> SecurityRuntime::setApprovalExpirationObserver(
    ApprovalService::ExpirationObserver observer) {
    if (state() == smithos::core::ServiceState::Running ||
        approvalService_.isHealthy()) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approval expiry observer must be configured before security runtime startup"));
    }
    expirationObserver_ = std::move(observer);
    return {};
}

Result<std::string> SecurityRuntime::requestApproval(
    const smithos::ipc::DBusCallContext& verifiedRequester,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime) {
    if (!auditInitialized_ || state() != smithos::core::ServiceState::Running) {
        return Result<std::string>(runtimeError(ErrorCategory::Service,
            "security runtime is not running"));
    }
    return approvalDispatcher_.request(verifiedRequester, operation, arguments, lifetime);
}

Result<std::string> SecurityRuntime::requestApproval(
    const std::string& trustedRequesterPrincipal,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& arguments,
    std::chrono::seconds lifetime) {
    if (!auditInitialized_ || state() != smithos::core::ServiceState::Running) {
        return Result<std::string>(runtimeError(ErrorCategory::Service,
            "security runtime is not running"));
    }

    return approvalDispatcher_.request(trustedRequesterPrincipal, operation, arguments, lifetime);
}

Result<void> SecurityRuntime::registerApprovedOperation(
    const std::string& operation, ApprovalDispatcher::Executor executor) {
    if (state() == smithos::core::ServiceState::Running) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approved operation registration is closed after security runtime startup"));
    }
    return approvalDispatcher_.registerOperation(operation, std::move(executor));
}

Result<void> SecurityRuntime::registerContextApprovedOperation(
    const std::string& operation, ApprovalDispatcher::ContextExecutor executor) {
    if (state() == smithos::core::ServiceState::Running) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approved operation registration is closed after security runtime startup"));
    }
    return approvalDispatcher_.registerContextOperation(operation, std::move(executor));
}

Result<void> SecurityRuntime::registerContextResultApprovedOperation(
    const std::string& operation, ApprovalDispatcher::ContextResultExecutor executor) {
    if (state() == smithos::core::ServiceState::Running) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approved operation registration is closed after security runtime startup"));
    }
    return approvalDispatcher_.registerContextResultOperation(operation, std::move(executor));
}

Result<void> SecurityRuntime::executeRegisteredApproval(
    const std::string& requestId,
    const std::string& trustedRequesterPrincipal,
    const std::string& operation,
    const std::vector<smithos::ipc::DBusValue>& exactArguments,
    const std::string& auditUserId) {
    if (!auditInitialized_ || state() != smithos::core::ServiceState::Running) {
        return Result<void>(runtimeError(ErrorCategory::Service,
            "security runtime is not running"));
    }
    return approvalDispatcher_.execute(requestId, trustedRequesterPrincipal,
        operation, exactArguments, auditUserId);
}

Result<std::vector<smithos::ipc::DBusValue>> SecurityRuntime::executeStoredApprovalWithResult(
    const std::string& requestId,
    const std::string& trustedRequesterPrincipal,
    const std::string& auditUserId) {
    if (!auditInitialized_ || state() != smithos::core::ServiceState::Running) {
        return Result<std::vector<smithos::ipc::DBusValue>>(runtimeError(
            ErrorCategory::Service, "security runtime is not running"));
    }
    return approvalDispatcher_.executeStoredWithResult(
        requestId, trustedRequesterPrincipal, auditUserId);
}

Result<void> SecurityRuntime::executeApproved(
    const std::string& requestId,
    const ApprovalRequest& exactRequest,
    const std::string& auditUserId,
    const std::function<Result<void>()>& executor) {
    if (!auditInitialized_ || state() != smithos::core::ServiceState::Running) {
        return Result<void>(runtimeError(ErrorCategory::Service,
            "security runtime is not running"));
    }
    if (!executor) {
        return Result<void>(runtimeError(ErrorCategory::InvalidArgument,
            "approved execution requires a valid executor"));
    }

    return executionGate_.execute(requestId, exactRequest, auditUserId, executor);
}

Result<void> SecurityRuntime::executeApprovalForCaller(
    const smithos::ipc::DBusCallContext& caller,
    const std::string& requestId) {
    if (caller.sender.empty() || !caller.hasUnixUser ||
        !caller.hasUnixProcess || caller.processId == 0) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approved execution requires daemon-verified D-Bus sender, UID, and PID"));
    }
    if (!auditInitialized_ || state() != smithos::core::ServiceState::Running) {
        return Result<void>(runtimeError(ErrorCategory::Service,
            "security runtime is not running"));
    }

    auto requesterPrincipal = caller.verifiedPrincipal();
    if (!requesterPrincipal.ok()) {
        return Result<void>(runtimeError(ErrorCategory::Permission,
            "approved execution requires a complete daemon-verified requester identity"));
    }
    const std::string userId = std::to_string(caller.userId);
    // If reconciliation is unavailable, inspect without consuming the
    // request and reject typed operations before they can launch anything.
    // Executor registrations are immutable once the runtime is running.
    if (!approvedExecutionResultObserver_) {
        auto hasResult = approvalDispatcher_.storedExecutionHasResult(
            requestId, requesterPrincipal.value());
        if (!hasResult.ok()) return Result<void>(hasResult.error());
        if (hasResult.value()) {
            return Result<void>(runtimeError(ErrorCategory::Service,
                "typed approved execution is unavailable because runtime reconciliation is not configured"));
        }
    }

    // Executor selection and one-shot approval consumption are performed by
    // one dispatcher operation, so a concurrent consumer cannot change the
    // executor type between inspection and execution.
    auto dispatched = approvalDispatcher_.executeStoredWithOptionalResult(
        requestId, requesterPrincipal.value(), userId);
    if (!dispatched.ok()) return Result<void>(dispatched.error());
    if (!dispatched.value()) return {};

    // A typed receipt represents backend-owned runtime state. Reconciliation
    // must be installed before such an executor can consume approval.
    if (!approvedExecutionResultObserver_) {
        return Result<void>(runtimeError(ErrorCategory::Service,
            "typed approved execution is unavailable because runtime reconciliation is not configured"));
    }
    auto observed = approvedExecutionResultObserver_(requestId, *dispatched.value());
    if (!observed.ok()) {
        return Result<void>(runtimeError(ErrorCategory::Service,
            "approved operation completed, but runtime result reconciliation failed: " +
            observed.error().message()));
    }
    return {};
}

} // namespace smithos::security
