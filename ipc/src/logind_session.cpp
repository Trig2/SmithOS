#include "smithos/ipc/logind_session.hpp"

#include <systemd/sd-login.h>

#include <cerrno>
#include <cstdlib>
#include <memory>
#include <sys/stat.h>

namespace smithos::ipc {
namespace {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

SmithError denied(const std::string& message, int code = 0) {
    return SmithError(ErrorCategory::Permission, code, message);
}

using OwnedCString = std::unique_ptr<char, decltype(&std::free)>;

} // namespace

Result<VerifiedUserSession> validateLogindSession(
    const LogindSessionProperties& properties, uid_t expectedCallerUid) {
    if (expectedCallerUid == 0 || expectedCallerUid == static_cast<uid_t>(-1)) {
        return Result<VerifiedUserSession>(denied(
            "graphical session routing requires a non-root caller UID"));
    }
    if (properties.sessionId.empty() || properties.sessionId.size() > 128 ||
        properties.sessionId.find('/') != std::string::npos ||
        properties.sessionId.find('\0') != std::string::npos) {
        return Result<VerifiedUserSession>(denied("logind returned an invalid session identifier"));
    }
    if (properties.userId != expectedCallerUid) {
        return Result<VerifiedUserSession>(denied(
            "logind session UID does not match the authenticated D-Bus caller"));
    }
    if (!properties.active || properties.state != "active") {
        return Result<VerifiedUserSession>(denied("caller session is not active"));
    }
    if (properties.remote) {
        return Result<VerifiedUserSession>(denied("remote sessions cannot receive desktop launches"));
    }
    if (properties.sessionClass != "user") {
        return Result<VerifiedUserSession>(denied("session is not a normal user session"));
    }
    if (properties.type != "wayland" && properties.type != "x11") {
        return Result<VerifiedUserSession>(denied("session is not a supported graphical session"));
    }
    if (properties.runtimePath.empty() || properties.runtimePath.front() != '/' ||
        properties.runtimePath.find('\0') != std::string::npos) {
        return Result<VerifiedUserSession>(denied("logind returned an invalid user runtime path"));
    }

    struct stat runtimeStatus {};
    if (lstat(properties.runtimePath.c_str(), &runtimeStatus) != 0) {
        return Result<VerifiedUserSession>(denied(
            "user runtime directory cannot be inspected", errno));
    }
    if (!S_ISDIR(runtimeStatus.st_mode) || S_ISLNK(runtimeStatus.st_mode) ||
        runtimeStatus.st_uid != expectedCallerUid ||
        (runtimeStatus.st_mode & 0077) != 0) {
        return Result<VerifiedUserSession>(denied(
            "user runtime directory ownership or permissions are unsafe"));
    }

    return Result<VerifiedUserSession>(VerifiedUserSession{
        properties.sessionId, properties.userId, properties.type, properties.runtimePath});
}

Result<VerifiedUserSession> resolveGraphicalSession(
    pid_t callerPid, uid_t expectedCallerUid) {
    if (callerPid <= 0 || expectedCallerUid == 0 ||
        expectedCallerUid == static_cast<uid_t>(-1)) {
        return Result<VerifiedUserSession>(denied("invalid authenticated caller identity"));
    }

    char* rawSessionId = nullptr;
    const int sessionResult = sd_pid_get_session(callerPid, &rawSessionId);
    OwnedCString sessionId(rawSessionId, &std::free);
    if (sessionResult < 0 || !sessionId || !*sessionId) {
        return Result<VerifiedUserSession>(denied(
            "caller PID is not associated with a logind session", -sessionResult));
    }

    LogindSessionProperties properties;
    properties.sessionId = sessionId.get();

    uid_t sessionUid = static_cast<uid_t>(-1);
    if (sd_session_get_uid(sessionId.get(), &sessionUid) < 0) {
        return Result<VerifiedUserSession>(denied("could not resolve logind session UID"));
    }
    properties.userId = sessionUid;

    const int active = sd_session_is_active(sessionId.get());
    if (active < 0) {
        return Result<VerifiedUserSession>(denied("could not determine whether session is active", -active));
    }
    properties.active = active > 0;

    const int remote = sd_session_is_remote(sessionId.get());
    if (remote < 0) {
        return Result<VerifiedUserSession>(denied("could not determine whether session is remote", -remote));
    }
    properties.remote = remote > 0;

    char* rawType = nullptr;
    const int typeResult = sd_session_get_type(sessionId.get(), &rawType);
    OwnedCString type(rawType, &std::free);
    if (typeResult < 0 || !type) {
        return Result<VerifiedUserSession>(denied("could not resolve logind session type", -typeResult));
    }
    properties.type = type.get();

    char* rawClass = nullptr;
    const int classResult = sd_session_get_class(sessionId.get(), &rawClass);
    OwnedCString sessionClass(rawClass, &std::free);
    if (classResult < 0 || !sessionClass) {
        return Result<VerifiedUserSession>(denied("could not resolve logind session class", -classResult));
    }
    properties.sessionClass = sessionClass.get();

    char* rawState = nullptr;
    const int stateResult = sd_session_get_state(sessionId.get(), &rawState);
    OwnedCString state(rawState, &std::free);
    if (stateResult < 0 || !state) {
        return Result<VerifiedUserSession>(denied("could not resolve logind session state", -stateResult));
    }
    properties.state = state.get();

    char* rawRuntimePath = nullptr;
    const int runtimeResult = sd_uid_get_runtime_path(expectedCallerUid, &rawRuntimePath);
    OwnedCString runtimePath(rawRuntimePath, &std::free);
    if (runtimeResult < 0 || !runtimePath) {
        return Result<VerifiedUserSession>(denied("could not resolve user runtime directory", -runtimeResult));
    }
    properties.runtimePath = runtimePath.get();

    return validateLogindSession(properties, expectedCallerUid);
}

} // namespace smithos::ipc
