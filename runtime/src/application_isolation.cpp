#include "smithos/runtime/application_isolation.hpp"

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <limits>
#include <fstream>
#include <memory>
#include <sstream>
#include <thread>
#include <systemd/sd-bus.h>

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


smithos::core::Result<SystemdApplicationScopeConfiguration>
buildSystemdApplicationScopeConfiguration(
    const ApplicationIsolationProfile& profile,
    std::uint32_t targetUid,
    const std::string& sessionId,
    std::uint32_t processId,
    std::uint64_t processStartTimeTicks) {
    auto valid = validateIsolationProfile(profile);
    if (!valid.ok()) return valid.error();
    if (targetUid == 0 || sessionId.empty() || sessionId.size() > 128 || processId <= 1 ||
        processStartTimeTicks == 0) {
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "systemd scope requires a non-root session and verified process incarnation");
    }
    for (unsigned char ch : sessionId) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-')) {
            return isolationError(smithos::core::ErrorCategory::InvalidArgument,
                EINVAL, "systemd scope session identifier contains unsupported characters");
        }
    }
    if (profile.level != ApplicationIsolationLevel::ResourceConstrained) {
        return isolationError(smithos::core::ErrorCategory::Service, ENOTSUP,
            "systemd cgroup scope configuration currently supports only resource-constrained profiles");
    }

    const auto& limits = profile.limits;
    // systemd's CPUQuotaPerSecUSec is a normalized quota per one-second
    // period; profile quota/period is converted without floating point.
    const std::uint64_t cpuQuotaPerSecond =
        (limits.cpuQuotaMicros * 1000000ULL) / limits.cpuPeriodMicros;
    if (cpuQuotaPerSecond == 0) {
        return isolationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "CPU quota rounds below the minimum supported systemd value");
    }

    SystemdApplicationScopeConfiguration config;
    config.unitName = "smithos-app-" + std::to_string(processId) + "-" +
        std::to_string(processStartTimeTicks) + ".scope";
    config.description = "SmithOS application " + profile.profileId +
        " for UID " + std::to_string(targetUid) + " session " + sessionId;
    config.processId = processId;
    config.memoryMaxBytes = limits.memoryMaxBytes;
    config.cpuQuotaPerSecondMicros = cpuQuotaPerSecond;
    config.tasksMax = limits.tasksMax;
    return config;
}


namespace {
struct BusDeleter {
    void operator()(sd_bus* bus) const { sd_bus_unref(bus); }
};
struct MessageDeleter {
    void operator()(sd_bus_message* message) const { sd_bus_message_unref(message); }
};
using BusPtr = std::unique_ptr<sd_bus, BusDeleter>;
using MessagePtr = std::unique_ptr<sd_bus_message, MessageDeleter>;

smithos::core::SmithError systemdError(int code, const std::string& message) {
    return isolationError(smithos::core::ErrorCategory::Service,
        code > 0 ? code : EIO, message);
}

int appendScopeProperty(sd_bus_message* message, const char* name,
                        const char* signature, const void* value) {
    int r = sd_bus_message_open_container(message, SD_BUS_TYPE_STRUCT, "sv");
    if (r < 0) return r;
    r = sd_bus_message_append_basic(message, SD_BUS_TYPE_STRING, &name);
    if (r < 0) return r;
    r = sd_bus_message_open_container(message, SD_BUS_TYPE_VARIANT, signature);
    if (r < 0) return r;
    const char type = signature[0];
    r = sd_bus_message_append_basic(message, type, value);
    if (r < 0) return r;
    r = sd_bus_message_close_container(message);
    if (r < 0) return r;
    return sd_bus_message_close_container(message);
}

smithos::core::Result<std::string> getUnitPropertyString(
    sd_bus* bus, const std::string& unitPath, const char* property) {
    sd_bus_error error = SD_BUS_ERROR_NULL;
    char* value = nullptr;
    const int r = sd_bus_get_property_string(
        bus, "org.freedesktop.systemd1", unitPath.c_str(),
        "org.freedesktop.systemd1.Unit", property, &error, &value);
    if (r < 0) {
        const std::string detail = error.message ? error.message : "systemd property query failed";
        sd_bus_error_free(&error);
        return systemdError(-r, detail);
    }
    std::string result = value ? value : "";
    free(value);
    sd_bus_error_free(&error);
    return result;
}

bool verifyProcessIncarnation(std::uint32_t pid, std::uint32_t uid,
                              std::uint64_t expectedStartTime) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string statLine;
    if (!std::getline(stat, statLine)) return false;
    const auto close = statLine.rfind(')');
    if (close == std::string::npos || close + 2 >= statLine.size()) return false;
    std::istringstream fields(statLine.substr(close + 2));
    std::string token;
    // The first token after the comm field is field 3 (state).
    for (int field = 3; field <= 22; ++field) {
        if (!(fields >> token)) return false;
        if (field == 22) {
            try {
                if (std::stoull(token) != expectedStartTime) return false;
            } catch (...) {
                return false;
            }
        }
    }

    std::ifstream status("/proc/" + std::to_string(pid) + "/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("Uid:", 0) == 0) {
            std::istringstream values(line.substr(4));
            std::uint64_t realUid = std::numeric_limits<std::uint64_t>::max();
            return static_cast<bool>(values >> realUid) && realUid == uid;
        }
    }
    return false;
}

bool readExactValue(const std::string& path, std::uint64_t expected) {
    std::ifstream input(path);
    std::uint64_t actual = 0;
    return input >> actual && actual == expected;
}
}


smithos::core::Result<SystemdApplicationScopeResult>
SystemdTransientScopeManager::createForBlockedProcess(
    const ApplicationIsolationProfile& profile,
    std::uint32_t targetUid,
    const std::string& sessionId,
    std::uint32_t processId,
    std::uint64_t processStartTimeTicks) {
    auto configResult = buildSystemdApplicationScopeConfiguration(
        profile, targetUid, sessionId, processId, processStartTimeTicks);
    if (!configResult.ok()) return configResult.error();
    const auto config = configResult.value();
    if (!verifyProcessIncarnation(processId, targetUid, processStartTimeTicks)) {
        return isolationError(smithos::core::ErrorCategory::Permission, ESRCH,
            "target PID, UID, or process start time does not match the requested incarnation");
    }

    sd_bus* rawBus = nullptr;
    int r = sd_bus_open_system(&rawBus);
    if (r < 0) return systemdError(-r, "cannot connect to the system systemd manager");
    BusPtr bus(rawBus);
    r = sd_bus_set_method_call_timeout(bus.get(), 250000);
    if (r < 0) return systemdError(-r, "cannot configure bounded systemd D-Bus call timeout");

    sd_bus_message* rawRequest = nullptr;
    r = sd_bus_message_new_method_call(
        bus.get(), &rawRequest, "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
        "StartTransientUnit");
    if (r < 0) return systemdError(-r, "cannot construct StartTransientUnit request");
    MessagePtr request(rawRequest);

    const char* unitName = config.unitName.c_str();
    const char* mode = "fail";
    r = sd_bus_message_append(request.get(), "ss", unitName, mode);
    if (r >= 0) r = sd_bus_message_open_container(request.get(), SD_BUS_TYPE_ARRAY, "(sv)");

    const char* descriptionName = "Description";
    const char* description = config.description.c_str();
    if (r >= 0) r = sd_bus_message_open_container(request.get(), SD_BUS_TYPE_STRUCT, "sv");
    if (r >= 0) r = sd_bus_message_append_basic(request.get(), SD_BUS_TYPE_STRING, &descriptionName);
    if (r >= 0) r = sd_bus_message_open_container(request.get(), SD_BUS_TYPE_VARIANT, "s");
    if (r >= 0) r = sd_bus_message_append_basic(request.get(), SD_BUS_TYPE_STRING, &description);
    if (r >= 0) r = sd_bus_message_close_container(request.get());
    if (r >= 0) r = sd_bus_message_close_container(request.get());

    const char* pidsName = "PIDs";
    const std::uint32_t pid = config.processId;
    if (r >= 0) r = sd_bus_message_open_container(request.get(), SD_BUS_TYPE_STRUCT, "sv");
    if (r >= 0) r = sd_bus_message_append_basic(request.get(), SD_BUS_TYPE_STRING, &pidsName);
    if (r >= 0) r = sd_bus_message_open_container(request.get(), SD_BUS_TYPE_VARIANT, "au");
    if (r >= 0) r = sd_bus_message_open_container(request.get(), SD_BUS_TYPE_ARRAY, "u");
    if (r >= 0) r = sd_bus_message_append_basic(request.get(), SD_BUS_TYPE_UINT32, &pid);
    if (r >= 0) r = sd_bus_message_close_container(request.get());
    if (r >= 0) r = sd_bus_message_close_container(request.get());
    if (r >= 0) r = sd_bus_message_close_container(request.get());

    const std::uint64_t memory = config.memoryMaxBytes;
    const std::uint64_t cpu = config.cpuQuotaPerSecondMicros;
    const std::uint64_t tasks = config.tasksMax;
    if (r >= 0) r = appendScopeProperty(request.get(), "MemoryMax", "t", &memory);
    if (r >= 0) r = appendScopeProperty(request.get(), "CPUQuotaPerSecUSec", "t", &cpu);
    if (r >= 0) r = appendScopeProperty(request.get(), "TasksMax", "t", &tasks);
    if (r >= 0) r = sd_bus_message_close_container(request.get());
    if (r >= 0) r = sd_bus_message_open_container(request.get(), SD_BUS_TYPE_ARRAY, "(sa(sv))");
    if (r >= 0) r = sd_bus_message_close_container(request.get());
    if (r < 0) return systemdError(-r, "cannot encode transient scope properties");

    sd_bus_message* rawReply = nullptr;
    sd_bus_error error = SD_BUS_ERROR_NULL;
    r = sd_bus_call(bus.get(), request.get(), 5000000, &error, &rawReply);
    if (r < 0) {
        const std::string detail = error.message ? error.message : "systemd rejected transient scope";
        sd_bus_error_free(&error);
        return systemdError(-r, detail);
    }
    sd_bus_error_free(&error);
    MessagePtr reply(rawReply);
    const char* jobPath = nullptr;
    r = sd_bus_message_read(reply.get(), "o", &jobPath);
    if (r < 0 || !jobPath)
        return systemdError(EIO, "systemd returned no transient scope job path");

    auto stopScope = [&]() {
        sd_bus_error stopError = SD_BUS_ERROR_NULL;
        sd_bus_message* stopReply = nullptr;
        (void)sd_bus_call_method(bus.get(), "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
            "StopUnit", &stopError, &stopReply, "ss", config.unitName.c_str(), "fail");
        sd_bus_error_free(&stopError);
        if (stopReply) sd_bus_message_unref(stopReply);
    };

    std::string unitPath;
    std::string activeState;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        sd_bus_error unitError = SD_BUS_ERROR_NULL;
        sd_bus_message* unitReply = nullptr;
        r = sd_bus_call_method(bus.get(), "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
            "GetUnit", &unitError, &unitReply, "s", config.unitName.c_str());
        if (r >= 0 && unitReply) {
            const char* pathValue = nullptr;
            if (sd_bus_message_read(unitReply, "o", &pathValue) >= 0 && pathValue)
                unitPath = pathValue;
        }
        if (unitReply) sd_bus_message_unref(unitReply);
        sd_bus_error_free(&unitError);

        if (!unitPath.empty()) {
            auto state = getUnitPropertyString(bus.get(), unitPath, "ActiveState");
            if (state.ok()) activeState = state.value();
            if (activeState == "active") break;
            if (activeState == "failed" || activeState == "inactive") {
                stopScope();
                return systemdError(EIO, "systemd transient scope did not become active");
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (activeState != "active" || unitPath.empty()) {
        stopScope();
        return systemdError(ETIMEDOUT, "systemd transient scope activation timed out");
    }

    auto controlGroup = getUnitPropertyString(bus.get(), unitPath, "ControlGroup");
    if (!controlGroup.ok() || controlGroup.value().empty() ||
        controlGroup.value().front() != '/' ||
        controlGroup.value().find("..") != std::string::npos) {
        stopScope();
        return systemdError(EIO, "systemd returned an invalid scope cgroup path");
    }

    // Confirm the exact PID is now in this scope's cgroup before reporting
    // success. The caller must still keep the exec guard blocked.
    std::ifstream procCgroup("/proc/" + std::to_string(processId) + "/cgroup");
    std::string line;
    bool membershipVerified = false;
    while (std::getline(procCgroup, line)) {
        if (line == "0::" + controlGroup.value()) {
            membershipVerified = true;
            break;
        }
    }
    const std::string cgroupRoot = "/sys/fs/cgroup" + controlGroup.value();
    std::ifstream cpuMax(cgroupRoot + "/cpu.max");
    std::uint64_t actualQuota = 0, actualPeriod = 0;
    const bool cpuVerified = static_cast<bool>(cpuMax >> actualQuota >> actualPeriod) &&
        actualQuota == config.cpuQuotaPerSecondMicros && actualPeriod == 1000000ULL;
    const bool memoryVerified = readExactValue(
        cgroupRoot + "/memory.max", config.memoryMaxBytes);
    const bool tasksVerified = readExactValue(
        cgroupRoot + "/pids.max", config.tasksMax);
    const bool identityVerified = verifyProcessIncarnation(
        processId, targetUid, processStartTimeTicks);
    if (!membershipVerified || !cpuVerified || !memoryVerified || !tasksVerified ||
        !identityVerified) {
        stopScope();
        return systemdError(EIO,
            "scope membership or effective cgroup controller values could not be verified");
    }

    return SystemdApplicationScopeResult{config, controlGroup.value()};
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
