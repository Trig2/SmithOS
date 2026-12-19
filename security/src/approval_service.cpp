#include "smithos/security/approval_service.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <limits>
#include <utility>

namespace smithos::security {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusValue;

SmithError serviceError(ErrorCategory category, const std::string& message) {
    return SmithError(category, 0, message);
}

// Each record is: request ID, requester principal, operation, expiry epoch-ms,
// argument count, followed by key/value pairs. All fields remain separate D-Bus
// strings, so arbitrary delimiters in user data cannot corrupt the framing.
std::vector<std::string> encodeSummary(const ApprovalSummary& item) {
    std::vector<std::string> row;
    row.reserve(5 + item.arguments.size() * 2);
    row.push_back(item.requestId);
    row.push_back(item.requesterPrincipal);
    row.push_back(item.operation);
    const auto expiry = std::chrono::duration_cast<std::chrono::milliseconds>(
        item.expiresAt.time_since_epoch()).count();
    row.push_back(std::to_string(expiry));
    row.push_back(std::to_string(item.arguments.size()));
    for (const auto& [key, value] : item.arguments) {
        row.push_back(key);
        row.push_back(value);
    }
    return row;
}
} // namespace

ApprovalService::ApprovalService(ApprovalManager& manager, AuditLogger& auditLogger,
                                 PolkitAuthority& authority,
                                 ApprovedExecutionHandler executeApproved,
                                 DecisionObserver decisionObserver,
                                 ExpirationObserver expirationObserver)
    : Service("approval"),
      manager_(manager),
      auditLogger_(auditLogger),
      authority_(authority),
      authenticator_(authority),
      broker_(manager, authenticator_, auditLogger),
      executeApproved_(std::move(executeApproved)),
      decisionObserver_(std::move(decisionObserver)),
      expirationObserver_(std::move(expirationObserver)) {}

ApprovalService::~ApprovalService() {
    shutdown();
}

Result<void> ApprovalService::initialize() {
    auto initialized = authority_.initialize();
    if (!initialized.ok()) return initialized;
    setState(smithos::core::ServiceState::Stopped);
    return {};
}

Result<void> ApprovalService::start() {
    if (running_.load()) return {};
    auto connected = dbus_.connect(true);
    if (!connected.ok()) return connected;

    auto named = dbus_.requestName("org.smithos.Approval");
    if (!named.ok()) {
        dbus_.disconnect();
        return named;
    }

    std::vector<DBusMethodInfo> methods;
    methods.emplace_back(
        "ListPending", "", "as", DBusMethodInfo::LegacyHandler{},
        DBusMethodInfo::TypedHandler{},
        [this](const smithos::ipc::DBusCallContext& caller,
               const std::vector<DBusValue>& args) { return listPending(caller, args); });
    methods.emplace_back(
        "Approve", "s", "", DBusMethodInfo::LegacyHandler{},
        DBusMethodInfo::TypedHandler{},
        [this](const smithos::ipc::DBusCallContext& caller,
               const std::vector<DBusValue>& args) { return decide(caller, args, true); });
    methods.emplace_back(
        "Deny", "s", "", DBusMethodInfo::LegacyHandler{},
        DBusMethodInfo::TypedHandler{},
        [this](const smithos::ipc::DBusCallContext& caller,
               const std::vector<DBusValue>& args) { return decide(caller, args, false); });
    methods.emplace_back(
        "ExecuteApproved", "s", "", DBusMethodInfo::LegacyHandler{},
        DBusMethodInfo::TypedHandler{},
        [this](const smithos::ipc::DBusCallContext& caller,
               const std::vector<DBusValue>& args) { return executeApproved(caller, args); });

    auto registered = dbus_.registerObject(
        "/org/smithos/Approval", "org.smithos.Approval", methods, {});
    if (!registered.ok()) {
        dbus_.disconnect();
        return registered;
    }

    running_.store(true);
    eventThread_ = std::thread(&ApprovalService::eventLoop, this);
    setState(smithos::core::ServiceState::Running);
    return {};
}

Result<void> ApprovalService::stop() {
    running_.store(false);
    if (eventThread_.joinable()) eventThread_.join();
    if (dbus_.isConnected()) {
        auto unregistered = dbus_.unregisterObject("/org/smithos/Approval");
        dbus_.disconnect();
        if (!unregistered.ok() &&
            unregistered.error().category() != ErrorCategory::NotFound) {
            setState(smithos::core::ServiceState::Failed);
            return unregistered;
        }
    }
    setState(smithos::core::ServiceState::Stopped);
    return {};
}

Result<void> ApprovalService::shutdown() {
    auto stopped = stop();
    authority_.shutdown();
    return stopped;
}

bool ApprovalService::isHealthy() const {
    return running_.load() && dbus_.isConnected() &&
           state() == smithos::core::ServiceState::Running;
}

void ApprovalService::eventLoop() {
    while (running_.load()) {
        dbus_.processEvents(100);
        const auto expired = manager_.purgeExpired();
        if (expirationObserver_) {
            for (const auto& requestId : expired) {
                std::string failure;
                try {
                    auto notified = expirationObserver_(requestId);
                    if (!notified.ok()) failure = notified.error().message();
                } catch (const std::exception& error) {
                    failure = error.what();
                } catch (...) {
                    failure = "expiration observer threw an unknown exception";
                }

                if (!failure.empty()) {
                    // Expiry is committed already. Record failed reconciliation
                    // while keeping the service loop alive for other requests.
                    (void)auditLogger_.logToolExecution(
                        "", "approval.expiration", "ReconcileRuntime",
                        "request_id=" + requestId, false, failure);
                }
            }
        }
    }
}

Result<std::vector<DBusValue>> ApprovalService::listPending(
    const smithos::ipc::DBusCallContext& caller,
    const std::vector<DBusValue>& arguments) {
    if (!arguments.empty() || caller.sender.empty() || !caller.hasUnixUser) {
        return serviceError(ErrorCategory::Permission,
            "pending approvals require daemon-verified caller credentials");
    }

    // Listing reveals operation arguments. Require a distinct interactive
    // PolicyKit authorization instead of exposing the queue to every bus user.
    const std::string uid = std::to_string(caller.userId);
    auto authorized = authority_.obtainAuthorization(
        "org.smithos.approval.list", "unix-user", uid,
        "Authenticate to view pending SmithOS system operations",
        "View pending approval requests and their exact operation details");
    const auto auditListAttempt = [this, &uid](const std::string& reason, bool success) {
        return auditLogger_.logAuthorizationRequest(
            "", uid, "approval.list", "ListPending", reason, success);
    };
    if (!authorized.ok()) {
        auto audited = auditListAttempt(
            "pending approval listing authentication failed: " + authorized.error().message(),
            false);
        if (!audited.ok()) {
            return serviceError(ErrorCategory::Database,
                "audit log write failed; refusing to disclose pending approvals");
        }
        return authorized.error();
    }
    auto auditSuccess = auditListAttempt("authenticated pending approval listing", true);
    if (!auditSuccess.ok()) {
        return serviceError(ErrorCategory::Database,
            "audit log write failed; refusing to disclose pending approvals");
    }

    auto pending = manager_.listPending(100);
    if (!pending.ok()) return pending.error();

    std::vector<std::string> encoded;
    for (const auto& item : pending.value()) {
        auto row = encodeSummary(item);
        encoded.insert(encoded.end(), row.begin(), row.end());
    }
    std::vector<DBusValue> result;
    result.emplace_back(std::move(encoded));
    return result;
}

Result<std::vector<DBusValue>> ApprovalService::decide(
    const smithos::ipc::DBusCallContext& caller,
    const std::vector<DBusValue>& arguments,
    bool approved) {
    if (arguments.size() != 1 || !std::holds_alternative<std::string>(arguments.front())) {
        return serviceError(ErrorCategory::InvalidArgument,
                            "approval decision requires exactly one request ID");
    }
    const auto& requestId = std::get<std::string>(arguments.front());
    if (requestId.empty() || requestId.size() > 128) {
        return serviceError(ErrorCategory::InvalidArgument, "invalid approval request ID");
    }

    auto result = broker_.decide(caller, requestId, approved);
    if (!result.ok()) return result.error();

    // ApprovalBroker has already authenticated and committed the decision.
    // Notify only after that succeeds; observers must not be used to execute
    // the operation merely because an approval was granted.
    if (decisionObserver_) {
        auto observed = decisionObserver_(requestId, approved);
        if (!observed.ok()) {
            // The broker has already committed the decision. Surface the
            // synchronization failure without implying the decision rolled
            // back or inviting callers to retry the same decision.
            return serviceError(ErrorCategory::Service,
                std::string("approval decision was committed, but runtime notification failed: ") +
                observed.error().message());
        }
    }
    return std::vector<DBusValue>{};
}

Result<std::vector<DBusValue>> ApprovalService::executeApproved(
    const smithos::ipc::DBusCallContext& caller,
    const std::vector<DBusValue>& arguments) {
    if (arguments.size() != 1 ||
        !std::holds_alternative<std::string>(arguments.front())) {
        return serviceError(ErrorCategory::InvalidArgument,
            "approved execution requires exactly one request ID");
    }
    if (!executeApproved_) {
        return serviceError(ErrorCategory::Service,
            "approved execution is unavailable");
    }

    const auto& requestId = std::get<std::string>(arguments.front());
    if (requestId.empty() || requestId.size() > 128) {
        return serviceError(ErrorCategory::InvalidArgument,
            "invalid approval request ID");
    }

    auto executed = executeApproved_(caller, requestId);
    if (!executed.ok()) return executed.error();
    return std::vector<DBusValue>{};
}

} // namespace smithos::security
