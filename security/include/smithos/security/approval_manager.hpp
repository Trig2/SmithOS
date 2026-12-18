#pragma once

#include <chrono>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>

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
    ApprovalManager() = default;
    ApprovalManager(const ApprovalManager&) = delete;
    ApprovalManager& operator=(const ApprovalManager&) = delete;

    // IDs are generated from the operating-system CSPRNG and are single-use.
    smithos::core::Result<std::string> requestApproval(const ApprovalRequest& request);

    // Called only by a trusted, user-authenticated approval frontend/broker.
    // The requester cannot approve its own request.
    smithos::core::Result<void> decide(const std::string& requestId,
                                       const std::string& approverPrincipal,
                                       bool approved);

    // Atomically consumes an approval only when the submitted operation and
    // complete argument map match the original request.
    smithos::core::Result<void> consume(const std::string& requestId,
                                        const ApprovalRequest& exactRequest);

    smithos::core::Result<ApprovalSummary> getPending(const std::string& requestId) const;
    void purgeExpired();

private:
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
