#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "smithos/core/error.hpp"

namespace smithos::security {

// A pending request is immutable once submitted. Arguments are compared exactly
// when the authorization is consumed.
struct ApprovalRequest {
    std::string requesterPrincipal;
    std::string operation;
    std::map<std::string, std::string> arguments;
    std::chrono::seconds lifetime{60};
};

struct ApprovalSummary {
    std::string requestId;
    std::string requesterPrincipal;
    std::string operation;
    std::map<std::string, std::string> arguments;
    std::chrono::system_clock::time_point expiresAt;
};

class ApprovalManager {
public:
    static constexpr std::size_t kMaximumStoredRequests = 10000;
    ApprovalManager() = default;
    ApprovalManager(const ApprovalManager&) = delete;
    ApprovalManager& operator=(const ApprovalManager&) = delete;

    // IDs are generated from the operating-system CSPRNG and are single-use.
    smithos::core::Result<std::string> requestApproval(const ApprovalRequest& request);

    // Atomically consumes an approval only when the submitted operation and
    // complete argument map match the original request.
    smithos::core::Result<void> consume(const std::string& requestId,
                                        const ApprovalRequest& exactRequest);

    smithos::core::Result<ApprovalSummary> getPending(const std::string& requestId) const;

    // Returns at most limit live, undecided requests. Expired entries are
    // removed; results are ordered by expiry time, then request ID.
    // The limit is bounded to prevent an untrusted D-Bus caller from forcing
    // an unbounded response or copy of the approval queue.
    smithos::core::Result<std::vector<ApprovalSummary>> listPending(
        std::size_t limit = 100);

    // Removes expired entries and returns their IDs for runtime reconciliation.\n    std::vector<std::string> purgeExpired();

private:
    friend class ApprovalBroker;

    smithos::core::Result<void> decideAuthenticated(
        const std::string& requestId,
        const std::string& approverPrincipal,
        bool approved,
        const std::function<smithos::core::Result<void>()>& beforeCommit);

    enum class State { Pending, Approved, Denied };
    struct Entry {
        ApprovalRequest request;
        std::chrono::system_clock::time_point expiresAt;
        State state = State::Pending;
        std::string approverPrincipal;
    };

    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> entries_;

    static std::string generateRequestId();
};

} // namespace smithos::security
