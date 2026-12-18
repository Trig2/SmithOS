#pragma once

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <mutex>
#include <deque>
#include <chrono>
#include <set>

#include "smithos/core/error.hpp"
#include "smithos/core/config.hpp"

namespace smithos::security {

using smithos::core::Result;
using smithos::core::SmithError;
using smithos::core::ErrorCategory;

enum class OperationClass {
    ReadOnly,
    Reversible,
    Sensitive,
    Destructive,
    Privileged
};

enum class PermissionDecision {
    Allow,
    Deny,
    RequireConfirmation,
    RequireElevation
};

struct PermissionPolicy {
    std::string toolName;
    OperationClass classification;
    PermissionDecision defaultDecision;
    std::vector<std::string> allowedUsers{};
    std::vector<std::string> deniedUsers{};
    bool requireExplicitApproval = false;
    int rateLimitPerMinute = 0;
};

struct AuthorizationRequest {
    std::string requestId;
    std::string toolName;
    std::string userId;
    std::string operation;
    std::map<std::string, std::string> arguments;
    OperationClass classification;
    std::chrono::system_clock::time_point timestamp;
};

struct AuthorizationResult {
    PermissionDecision decision;
    std::string reason;
    bool requiresConfirmation = false;
    bool requiresElevation = false;
    std::string confirmationId;
};

class PermissionManager {
public:
    PermissionManager() = default;

    Result<void> initialize(const std::shared_ptr<smithos::core::Config>& config);
    Result<void> loadPolicies();

    Result<AuthorizationResult> authorize(const AuthorizationRequest& request);

    Result<void> addPolicy(const PermissionPolicy& policy);
    Result<void> removePolicy(const std::string& toolName);
    Result<PermissionPolicy> getPolicy(const std::string& toolName) const;

    Result<void> setUserPermission(const std::string& userId, const std::string& toolName, bool allowed);
    Result<bool> checkUserPermission(const std::string& userId, const std::string& toolName) const;

    OperationClass classifyOperation(const std::string& toolName, const std::string& operation) const;

private:
    std::shared_ptr<smithos::core::Config> config_;
    std::map<std::string, PermissionPolicy> policies_;
    std::map<std::string, PermissionPolicy> builtInPolicies_;
    std::map<std::string, std::map<std::string, bool>> userPermissions_;
    std::map<std::string, std::deque<std::chrono::steady_clock::time_point>> requestHistory_;
    mutable std::mutex mutex_;

    void loadDefaultPolicies();
    PermissionDecision evaluatePolicy(const PermissionPolicy& policy, const AuthorizationRequest& request) const;
};

}
