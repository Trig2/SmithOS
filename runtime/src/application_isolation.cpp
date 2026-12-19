#include "smithos/runtime/application_isolation.hpp"

#include <cerrno>

namespace smithos::runtime {
namespace {
smithos::core::SmithError isolationError(
    smithos::core::ErrorCategory category, int code, const std::string& message) {
    return smithos::core::SmithError(category, code, message);
}
}

smithos::core::Result<void> validateIsolationProfile(
    const ApplicationIsolationProfile& profile) {
    if (profile.profileId.empty() || profile.profileId.size() > 128)
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "isolation profile ID must contain 1..128 bytes");
    if (profile.level != ApplicationIsolationLevel::None &&
        profile.level != ApplicationIsolationLevel::ResourceConstrained &&
        profile.level != ApplicationIsolationLevel::Restricted) {
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "isolation profile has an unsupported isolation level");
    }
    for (unsigned char ch : profile.profileId) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'))
            return isolationError(smithos::core::ErrorCategory::InvalidArgument,
                EINVAL, "isolation profile ID contains unsupported characters");
    }
    if (profile.level == ApplicationIsolationLevel::None) {
        if (profile.limits.memoryMaxBytes != 0 ||
            profile.limits.cpuQuotaMicros != 0 ||
            profile.limits.tasksMax != 0 ||
            profile.limits.fileSizeMaxBytes != 0 ||
            profile.requirePrivateTmp) {
            return isolationError(smithos::core::ErrorCategory::InvalidArgument,
                EINVAL, "unisolated profile cannot declare enforcement limits");
        }
        return {};
    }

    const auto& limits = profile.limits;
    if (limits.memoryMaxBytes < 16ULL * 1024 * 1024 ||
        limits.memoryMaxBytes > 1024ULL * 1024 * 1024 * 1024 ||
        limits.cpuQuotaMicros < 1000 || limits.cpuQuotaMicros > 1000000000ULL ||
        limits.cpuPeriodMicros < 1000 || limits.cpuPeriodMicros > 1000000 ||
        limits.tasksMax == 0 || limits.tasksMax > 65536 ||
        limits.fileSizeMaxBytes == 0 ||
        limits.fileSizeMaxBytes > (1ULL << 50)) {
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "resource-constrained profile has missing or out-of-range limits");
    }
    if (!profile.requireNoNewPrivileges) {
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "isolated profiles must require no_new_privs");
    }
    if (profile.level == ApplicationIsolationLevel::Restricted &&
        !profile.requirePrivateTmp) {
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "restricted profile requires private temporary storage");
    }
    return {};
}

smithos::core::Result<void> UnavailableApplicationIsolationEnforcer::enforceForLaunch(
    const ApplicationIsolationProfile& profile,
    std::uint32_t targetUid,
    const std::string& sessionId) {
    auto valid = validateIsolationProfile(profile);
    if (!valid.ok()) return valid;
    if (targetUid == 0 || sessionId.empty())
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "isolation enforcement requires a non-root UID and verified session");
    return isolationError(smithos::core::ErrorCategory::Service, ENOTSUP,
        "application isolation backend is unavailable; launch must fail closed");
}

} // namespace smithos::runtime
