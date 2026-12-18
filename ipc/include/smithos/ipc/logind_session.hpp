#pragma once

#include <sys/types.h>
#include <string>

#include "smithos/core/error.hpp"

namespace smithos::ipc {

// Snapshot of the logind properties needed to authorize a desktop-session route.
// These values must come from logind, never from D-Bus method arguments.
struct LogindSessionProperties {
    std::string sessionId;
    uid_t userId = static_cast<uid_t>(-1);
    bool active = false;
    bool remote = true;
    std::string type;
    std::string sessionClass;
    std::string state;
    std::string runtimePath;
};

struct VerifiedUserSession {
    std::string sessionId;
    uid_t userId = static_cast<uid_t>(-1);
    std::string type;
    std::string runtimePath;
};

// Pure policy/filesystem validation, separated from the logind lookup for tests.
smithos::core::Result<VerifiedUserSession> validateLogindSession(
    const LogindSessionProperties& properties, uid_t expectedCallerUid);

// Resolve the kernel/D-Bus-derived caller PID to its logind session. Fails closed
// unless it is the caller's active, local, graphical user session.
smithos::core::Result<VerifiedUserSession> resolveGraphicalSession(
    pid_t callerPid, uid_t expectedCallerUid);

} // namespace smithos::ipc
