#pragma once

#include <cstdint>
#include <string>

#include "smithos/core/error.hpp"

namespace smithos::runtime {

enum class ApplicationIsolationLevel {
    None,
    ResourceConstrained,
    Restricted
};

struct ApplicationResourceLimits {
    std::uint64_t memoryMaxBytes = 0;
    std::uint64_t cpuQuotaMicros = 0;
    std::uint64_t cpuPeriodMicros = 100000;
    std::uint32_t tasksMax = 0;
    std::uint64_t fileSizeMaxBytes = 0;
};

struct ApplicationIsolationProfile {
    std::string profileId;
    ApplicationIsolationLevel level = ApplicationIsolationLevel::None;
    ApplicationResourceLimits limits;
    bool requireNoNewPrivileges = true;
    bool requirePrivateTmp = false;
};

smithos::core::Result<void> validateIsolationProfile(
    const ApplicationIsolationProfile& profile);

// A launch adapter must obtain a successful enforcement result before it
// dispatches to the session broker. Merely selecting a profile is not proof
// that a process is isolated.
class IApplicationIsolationEnforcer {
public:
    virtual ~IApplicationIsolationEnforcer() = default;
    virtual smithos::core::Result<void> enforceForLaunch(
        const ApplicationIsolationProfile& profile,
        std::uint32_t targetUid,
        const std::string& sessionId) = 0;
};

// Explicit fail-closed implementation used until a supported, testable
// per-session isolation backend is integrated. It never reports success.
class UnavailableApplicationIsolationEnforcer final
    : public IApplicationIsolationEnforcer {
public:
    smithos::core::Result<void> enforceForLaunch(
        const ApplicationIsolationProfile& profile,
        std::uint32_t targetUid,
        const std::string& sessionId) override;
};

} // namespace smithos::runtime
