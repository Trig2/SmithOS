#include "smithos/security/permission_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <chrono>
#include <cstddef>
#include <algorithm>

namespace smithos::security {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

namespace {
int decisionStrength(PermissionDecision decision) {
    switch (decision) {
        case PermissionDecision::Allow: return 0;
        case PermissionDecision::RequireConfirmation: return 1;
        case PermissionDecision::RequireElevation: return 2;
        case PermissionDecision::Deny: return 3;
    }
    return 3;
}

bool isAtLeastAsRestrictive(const PermissionPolicy& candidate,
                            const PermissionPolicy& baseline) {
    if (static_cast<int>(candidate.classification) < static_cast<int>(baseline.classification) ||
        decisionStrength(candidate.defaultDecision) < decisionStrength(baseline.defaultDecision) ||
        (baseline.requireExplicitApproval && !candidate.requireExplicitApproval)) {
        return false;
    }
    if (!baseline.allowedUsers.empty()) {
        if (candidate.allowedUsers.empty()) return false;
        for (const auto& user : candidate.allowedUsers) {
            if (std::find(baseline.allowedUsers.begin(), baseline.allowedUsers.end(), user) == baseline.allowedUsers.end())
                return false;
        }
    }
    for (const auto& user : baseline.deniedUsers) {
        if (std::find(candidate.deniedUsers.begin(), candidate.deniedUsers.end(), user) == candidate.deniedUsers.end())
            return false;
    }
    // A zero limit means unlimited. Once a built-in policy has a finite
    // limit, overrides may only keep or lower that limit.
    if (baseline.rateLimitPerMinute > 0 &&
        (candidate.rateLimitPerMinute == 0 ||
         candidate.rateLimitPerMinute > baseline.rateLimitPerMinute)) {
        return false;
    }
    return true;
}
} // namespace

Result<void> PermissionManager::initialize(const std::shared_ptr<smithos::core::Config>& config) {
    config_ = config;
    loadDefaultPolicies();
    return loadPolicies();
}

void PermissionManager::loadDefaultPolicies() {
    std::lock_guard<std::mutex> lock(mutex_);

    policies_["filesystem.list"] = {"filesystem.list", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["filesystem.read"] = {"filesystem.read", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["filesystem.search"] = {"filesystem.search", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["filesystem.info"] = {"filesystem.info", OperationClass::ReadOnly, PermissionDecision::Allow};

    // The system daemon runs with elevated privileges and these methods accept
    // caller-supplied paths. Treat every mutation as privileged, even when the
    // requested change appears reversible, and require a human approval.
    policies_["filesystem.write"] = {"filesystem.write", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["filesystem.copy"] = {"filesystem.copy", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["filesystem.move"] = {"filesystem.move", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["filesystem.mkdir"] = {"filesystem.mkdir", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["filesystem.delete"] = {"filesystem.delete", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};

    policies_["process.list"] = {"process.list", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["process.info"] = {"process.info", OperationClass::ReadOnly, PermissionDecision::Allow};

    policies_["process.start"] = {"process.start", OperationClass::Reversible, PermissionDecision::RequireConfirmation};
    policies_["process.terminate"] = {"process.terminate", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["process.kill"] = {"process.kill", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};

    policies_["application.list"] = {"application.list", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["application.info"] = {"application.info", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["application.launch"] = {"application.launch", OperationClass::Reversible, PermissionDecision::RequireConfirmation};
    policies_["application.terminate"] = {"application.terminate", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};

    policies_["application.install"] = {"application.install", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["application.remove"] = {"application.remove", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};

    policies_["service.list"] = {"service.list", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["service.info"] = {"service.info", OperationClass::ReadOnly, PermissionDecision::Allow};

    policies_["service.start"] = {"service.start", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["service.stop"] = {"service.stop", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["service.restart"] = {"service.restart", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["service.enable"] = {"service.enable", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["service.disable"] = {"service.disable", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["service.logs"] = {"service.logs", OperationClass::Sensitive, PermissionDecision::RequireConfirmation};

    policies_["hardware.info"] = {"hardware.info", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["network.info"] = {"network.info", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["network.interface.up"] = {"network.interface.up", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["network.interface.down"] = {"network.interface.down", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["network.static_ip"] = {"network.static_ip", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["network.dhcp"] = {"network.dhcp", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["network.dns"] = {"network.dns", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["power.info"] = {"power.info", OperationClass::ReadOnly, PermissionDecision::Allow};
    policies_["power.suspend"] = {"power.suspend", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["power.hibernate"] = {"power.hibernate", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["power.shutdown"] = {"power.shutdown", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["power.reboot"] = {"power.reboot", OperationClass::Privileged, PermissionDecision::RequireElevation, {}, {}, true};
    policies_["power.brightness"] = {"power.brightness", OperationClass::Sensitive, PermissionDecision::RequireConfirmation};
    policies_["power.profile"] = {"power.profile", OperationClass::Sensitive, PermissionDecision::RequireConfirmation};
    policies_["uptime.info"] = {"uptime.info", OperationClass::ReadOnly, PermissionDecision::Allow};

    builtInPolicies_ = policies_;
}

Result<void> PermissionManager::loadPolicies() {
    // A null config intentionally means use built-in fail-safe policies only.
    // Runtime policy overrides are loaded when a Config instance is supplied.
    if (!config_) return Result<void>(SmithError::Ok());

    auto policiesJson = config_->get<nlohmann::json>("security.policies");
    if (!policiesJson.ok()) {
        return Result<void>(SmithError::Ok());
    }
    if (!policiesJson.value().is_object()) {
        return Result<void>(SmithError(ErrorCategory::Config, 0,
            "security.policies must be a JSON object"));
    }

    std::map<std::string, PermissionPolicy> loadedPolicies;
    try {
        for (const auto& [key, value] : policiesJson.value().items()) {
            if (!value.is_object()) {
                return Result<void>(SmithError(ErrorCategory::Config, 0,
                    "policy must be a JSON object: " + key));
            }

            const int classification = value.value("classification", 0);
            const int decision = value.value("defaultDecision", 0);
            if (classification < static_cast<int>(OperationClass::ReadOnly) ||
                classification > static_cast<int>(OperationClass::Privileged) ||
                decision < static_cast<int>(PermissionDecision::Allow) ||
                decision > static_cast<int>(PermissionDecision::RequireElevation)) {
                return Result<void>(SmithError(ErrorCategory::Config, 0,
                    "policy contains an invalid classification or decision: " + key));
            }

            PermissionPolicy policy;
            policy.toolName = key;
            policy.classification = static_cast<OperationClass>(classification);
            policy.defaultDecision = static_cast<PermissionDecision>(decision);
            policy.requireExplicitApproval = value.value("requireExplicitApproval", false);
            policy.rateLimitPerMinute = value.value("rateLimitPerMinute", 0);
            if (policy.rateLimitPerMinute < 0) {
                return Result<void>(SmithError(ErrorCategory::Config, 0,
                    "policy rateLimitPerMinute cannot be negative: " + key));
            }

            for (const auto* field : {"allowedUsers", "deniedUsers"}) {
                if (!value.contains(field)) continue;
                if (!value[field].is_array()) {
                    return Result<void>(SmithError(ErrorCategory::Config, 0,
                        std::string("policy field must be an array: ") + field));
                }
                for (const auto& user : value[field]) {
                    if (!user.is_string()) {
                        return Result<void>(SmithError(ErrorCategory::Config, 0,
                            std::string("policy user entries must be strings: ") + field));
                    }
                    if (std::string(field) == "allowedUsers") {
                        policy.allowedUsers.push_back(user.get<std::string>());
                    } else {
                        policy.deniedUsers.push_back(user.get<std::string>());
                    }
                }
            }
            loadedPolicies.emplace(key, std::move(policy));
        }
    } catch (const nlohmann::json::exception& ex) {
        return Result<void>(SmithError(ErrorCategory::Config, 0,
            std::string("invalid security policy configuration: ") + ex.what()));
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& [key, policy] : loadedPolicies) {
        const auto baseline = builtInPolicies_.find(key);
        if (baseline != builtInPolicies_.end() &&
            !isAtLeastAsRestrictive(policy, baseline->second)) {
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                "configuration cannot weaken built-in security policy: " + key));
        }
        policies_.insert_or_assign(key, std::move(policy));
    }
    return Result<void>(SmithError::Ok());
}

Result<AuthorizationResult> PermissionManager::authorize(const AuthorizationRequest& request) {
    std::lock_guard<std::mutex> lock(mutex_);

    AuthorizationResult result;
    result.decision = PermissionDecision::Deny;
    result.reason = "no policy found";

    auto it = policies_.find(request.toolName);
    if (it == policies_.end()) {
        result.reason = "no policy for tool: " + request.toolName;
        return Result<AuthorizationResult>(std::move(result));
    }

    const auto& policy = it->second;

    if (policy.rateLimitPerMinute > 0) {
        const auto now = std::chrono::steady_clock::now();
        const auto cutoff = now - std::chrono::minutes(1);
        for (auto entry = requestHistory_.begin(); entry != requestHistory_.end();) {
            auto& timestamps = entry->second;
            while (!timestamps.empty() && timestamps.front() <= cutoff) {
                timestamps.pop_front();
            }
            if (timestamps.empty()) {
                entry = requestHistory_.erase(entry);
            } else {
                ++entry;
            }
        }

        const std::string key = request.toolName + "\n" + request.userId;
        auto& history = requestHistory_[key];
        if (history.size() >= static_cast<size_t>(policy.rateLimitPerMinute)) {
            result.decision = PermissionDecision::Deny;
            result.reason = "authorization rate limit exceeded";
            return Result<AuthorizationResult>(std::move(result));
        }
        history.push_back(now);
    }

    result.decision = evaluatePolicy(policy, request);
    if (policy.requireExplicitApproval &&
        result.decision == PermissionDecision::Allow) {
        result.decision = PermissionDecision::RequireConfirmation;
    }

    if (result.decision == PermissionDecision::RequireConfirmation) {
        result.requiresConfirmation = true;
        result.confirmationId = request.requestId;
    }
    if (result.decision == PermissionDecision::RequireElevation) {
        result.requiresElevation = true;
        if (policy.requireExplicitApproval) {
            result.requiresConfirmation = true;
            result.confirmationId = request.requestId;
        }
    }

    return Result<AuthorizationResult>(std::move(result));
}

PermissionDecision PermissionManager::evaluatePolicy(const PermissionPolicy& policy, const AuthorizationRequest& request) const {
    for (const auto& denied : policy.deniedUsers) {
        if (denied == request.userId || denied == "*") {
            return PermissionDecision::Deny;
        }
    }
    if (!policy.allowedUsers.empty()) {
        bool allowed = false;
        for (const auto& allowedUser : policy.allowedUsers) {
            if (allowedUser == request.userId || allowedUser == "*") {
                allowed = true;
                break;
            }
        }
        if (!allowed) return PermissionDecision::Deny;
    }

    // Check user-specific permissions
    auto toolIt = userPermissions_.find(policy.toolName);
    if (toolIt != userPermissions_.end()) {
        auto userIt = toolIt->second.find(request.userId);
        if (userIt != toolIt->second.end() && !userIt->second) {
            return PermissionDecision::Deny;
        }
    }

    return policy.defaultDecision;
}

Result<void> PermissionManager::addPolicy(const PermissionPolicy& policy) {
    if (policy.toolName.empty() ||
        static_cast<int>(policy.classification) < static_cast<int>(OperationClass::ReadOnly) ||
        static_cast<int>(policy.classification) > static_cast<int>(OperationClass::Privileged) ||
        static_cast<int>(policy.defaultDecision) < static_cast<int>(PermissionDecision::Allow) ||
        static_cast<int>(policy.defaultDecision) > static_cast<int>(PermissionDecision::RequireElevation) ||
        policy.rateLimitPerMinute < 0) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "policy contains an empty name or invalid classification, decision, or rate limit"));
    }
    const auto hasEmpty = [](const std::vector<std::string>& users) {
        return std::any_of(users.begin(), users.end(),
            [](const std::string& user) { return user.empty(); });
    };
    if (hasEmpty(policy.allowedUsers) || hasEmpty(policy.deniedUsers)) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "policy user allow/deny lists cannot contain empty identities"));
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const auto baseline = builtInPolicies_.find(policy.toolName);
    if (baseline != builtInPolicies_.end() &&
        !isAtLeastAsRestrictive(policy, baseline->second)) {
        return Result<void>(SmithError(ErrorCategory::Permission, 0,
            "cannot weaken built-in security policy: " + policy.toolName));
    }
    policies_[policy.toolName] = policy;
    return Result<void>(SmithError::Ok());
}

Result<void> PermissionManager::removePolicy(const std::string& toolName) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (builtInPolicies_.find(toolName) != builtInPolicies_.end()) {
        return Result<void>(SmithError(ErrorCategory::Permission, 0,
            "cannot remove built-in security policy: " + toolName));
    }
    policies_.erase(toolName);
    return Result<void>(SmithError::Ok());
}

Result<PermissionPolicy> PermissionManager::getPolicy(const std::string& toolName) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = policies_.find(toolName);
    if (it == policies_.end()) {
        return Result<PermissionPolicy>(SmithError(ErrorCategory::NotFound, 0, "policy not found: " + toolName));
    }
    return Result<PermissionPolicy>(it->second);
}

Result<void> PermissionManager::setUserPermission(const std::string& userId, const std::string& toolName, bool allowed) {
    std::lock_guard<std::mutex> lock(mutex_);
    userPermissions_[toolName][userId] = allowed;
    return Result<void>(SmithError::Ok());
}

Result<bool> PermissionManager::checkUserPermission(const std::string& userId, const std::string& toolName) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto toolIt = userPermissions_.find(toolName);
    if (toolIt == userPermissions_.end()) return Result<bool>(false);
    auto userIt = toolIt->second.find(userId);
    return Result<bool>(userIt != toolIt->second.end() && userIt->second);
}

OperationClass PermissionManager::classifyOperation(const std::string& toolName, const std::string& operation) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = policies_.find(toolName);
    if (it != policies_.end()) {
        return it->second.classification;
    }

    if (operation.rfind("list", 0) == 0 || operation.rfind("read", 0) == 0 ||
        operation.rfind("info", 0) == 0 || operation.rfind("search", 0) == 0) {
        return OperationClass::ReadOnly;
    }
    if (operation.rfind("write", 0) == 0 || operation.rfind("copy", 0) == 0 ||
        operation.rfind("move", 0) == 0 || operation.rfind("create", 0) == 0) {
        return OperationClass::Reversible;
    }
    if (operation.rfind("delete", 0) == 0 || operation.rfind("remove", 0) == 0 ||
        operation.rfind("kill", 0) == 0) {
        return OperationClass::Destructive;
    }
    if (operation.rfind("install", 0) == 0 || operation.rfind("enable", 0) == 0 ||
        operation.rfind("disable", 0) == 0 || operation.rfind("start", 0) == 0 ||
        operation.rfind("stop", 0) == 0 || operation.rfind("restart", 0) == 0) {
        return OperationClass::Privileged;
    }

    return OperationClass::Sensitive;
}

}
