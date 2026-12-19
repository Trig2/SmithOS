#include "smithos/security/approval_manager.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <sys/random.h>

namespace smithos::security {
namespace {
smithos::core::SmithError approvalError(const std::string& message) {
    return smithos::core::SmithError(smithos::core::ErrorCategory::Permission, 0, message);
}

// Requester principals created from D-Bus calls include the unique sender and
// the daemon-resolved UID. PolicyKit approver principals contain only the UID.
// Compare the authenticated UID component as well as exact principal equality,
// otherwise the same Unix user could approve their own request via a second
// process with a different D-Bus sender.
bool isSameAuthenticatedUser(const std::string& requesterPrincipal,
                             const std::string& approverPrincipal) {
    if (requesterPrincipal == approverPrincipal) return true;

    constexpr char kUnixUserMarker[] = "|unix-user:";
    const auto marker = requesterPrincipal.rfind(kUnixUserMarker);
    if (marker == std::string::npos) return false;

    return requesterPrincipal.substr(marker + 1) == approverPrincipal;
}
}

std::string ApprovalManager::generateRequestId() {
    std::array<unsigned char, 32> bytes{};
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::getrandom(bytes.data() + offset, bytes.size() - offset, 0);
        if (count < 0) {
            if (errno == EINTR) continue;
            return {};
        }
        if (count == 0) return {};
        offset += static_cast<std::size_t>(count);
    }

    static constexpr char hex[] = "0123456789abcdef";
    std::string id;
    id.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        id.push_back(hex[byte >> 4]);
        id.push_back(hex[byte & 0x0f]);
    }
    return id;
}

smithos::core::Result<std::string> ApprovalManager::requestApproval(const ApprovalRequest& request) {
    if (request.requesterPrincipal.empty() || request.operation.empty() ||
        request.lifetime <= std::chrono::seconds::zero() ||
        request.lifetime > std::chrono::minutes(5)) {
        return approvalError("invalid approval request or lifetime (maximum 5 minutes)");
    }

    const auto now = std::chrono::system_clock::now();
    const auto expiresAt = now + request.lifetime;
    std::lock_guard<std::mutex> lock(mutex_);

    // Expiry removal is owned by purgeExpired(), which returns IDs to the
    // runtime observer. Do not silently erase records here: doing so could
    // leave their correlated execution handles permanently LaunchPending.
    if (entries_.size() >= kMaximumStoredRequests) {
        return approvalError("approval request capacity is full");
    }

    // Request IDs are CSPRNG-generated, but uniqueness is still an invariant,
    // not a probability assumption. Never return an ID whose map insertion
    // failed: doing so could alias an older approval and its execution context.
    constexpr unsigned int kMaximumIdAttempts = 8;
    for (unsigned int attempt = 0; attempt < kMaximumIdAttempts; ++attempt) {
        const auto id = generateRequestId();
        if (id.empty()) {
            return approvalError("operating-system random source unavailable");
        }
        auto inserted = entries_.emplace(
            id, Entry{request, expiresAt, State::Pending, {}});
        if (inserted.second) return id;
    }

    return approvalError(
        "could not allocate a unique approval request ID after bounded retries");
}

smithos::core::Result<void> ApprovalManager::decideAuthenticated(
    const std::string& requestId, const std::string& approverPrincipal, bool approved,
    const std::function<smithos::core::Result<void>()>& beforeCommit) {
    if (approverPrincipal.empty()) return smithos::core::Result<void>(approvalError("approver identity is required"));

    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = entries_.find(requestId);
    if (it == entries_.end()) return smithos::core::Result<void>(approvalError("approval request not found or already consumed"));

    auto& entry = it->second;
    if (std::chrono::system_clock::now() >= entry.expiresAt) {
        // Keep the record until purgeExpired() reports its ID to the runtime
        // lifecycle observer; an attempted decision must not consume the event.
        return smithos::core::Result<void>(approvalError("approval request expired"));
    }
    if (entry.state != State::Pending) return smithos::core::Result<void>(approvalError("approval request already decided"));
    if (isSameAuthenticatedUser(entry.request.requesterPrincipal, approverPrincipal)) {
        return smithos::core::Result<void>(approvalError("requester cannot approve its own operation"));
    }

    if (!beforeCommit) {
        return smithos::core::Result<void>(approvalError("approval audit commit hook is required"));
    }
    auto audited = beforeCommit();
    if (!audited.ok()) return audited;

    entry.state = approved ? State::Approved : State::Denied;
    entry.approverPrincipal = approverPrincipal;
    return {};
}

smithos::core::Result<void> ApprovalManager::consume(
    const std::string& requestId, const ApprovalRequest& exactRequest) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = entries_.find(requestId);
    if (it == entries_.end()) return smithos::core::Result<void>(approvalError("approval request not found or already consumed"));

    auto& entry = it->second;
    if (std::chrono::system_clock::now() >= entry.expiresAt) {
        // Preserve the expiry record until purgeExpired() can notify runtime
        // observers and reconcile any correlated execution handle.
        return smithos::core::Result<void>(approvalError("approval request expired"));
    }
    if (entry.state != State::Approved) return smithos::core::Result<void>(approvalError("operation has not been approved"));
    if (entry.request.requesterPrincipal != exactRequest.requesterPrincipal ||
        entry.request.operation != exactRequest.operation ||
        entry.request.arguments != exactRequest.arguments) {
        return smithos::core::Result<void>(approvalError("approved operation does not match requested operation"));
    }

    entries_.erase(it);
    return {};
}

smithos::core::Result<ApprovalSummary> ApprovalManager::getPending(const std::string& requestId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = entries_.find(requestId);
    if (it == entries_.end() || std::chrono::system_clock::now() >= it->second.expiresAt ||
        it->second.state != State::Pending) {
        return approvalError("pending approval not found");
    }

    const auto& entry = it->second;
    return ApprovalSummary{requestId, entry.request.requesterPrincipal,
                           entry.request.operation, entry.request.arguments, entry.expiresAt};
}

smithos::core::Result<std::vector<ApprovalSummary>> ApprovalManager::listPending(std::size_t limit) {
    constexpr std::size_t kMaximumPendingResults = 500;
    if (limit == 0 || limit > kMaximumPendingResults) {
        return approvalError("pending approval limit must be between 1 and 500");
    }

    const auto now = std::chrono::system_clock::now();
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ApprovalSummary> pending;
    pending.reserve(std::min(limit, entries_.size()));

    for (auto it = entries_.begin(); it != entries_.end();) {
        // Keep expired records until purgeExpired() can report their IDs
        // to the runtime lifecycle observer. They are omitted from UI results
        // but must not be silently consumed by a read operation.
        if (now >= it->second.expiresAt) {
            ++it;
            continue;
        }

        const auto& entry = it->second;
        if (entry.state == State::Pending) {
            pending.push_back(ApprovalSummary{
                it->first,
                entry.request.requesterPrincipal,
                entry.request.operation,
                entry.request.arguments,
                entry.expiresAt
            });
        }
        ++it;
    }

    std::sort(pending.begin(), pending.end(),
        [](const ApprovalSummary& left, const ApprovalSummary& right) {
            if (left.expiresAt != right.expiresAt) return left.expiresAt < right.expiresAt;
            return left.requestId < right.requestId;
        });
    if (pending.size() > limit) pending.resize(limit);
    return pending;
}

std::vector<std::string> ApprovalManager::purgeExpired() {
    const auto now = std::chrono::system_clock::now();
    std::vector<std::string> expired;
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (now >= it->second.expiresAt) {
            expired.push_back(it->first);
            it = entries_.erase(it);
        } else {
            ++it;
        }
    }
    return expired;
}

} // namespace smithos::security
