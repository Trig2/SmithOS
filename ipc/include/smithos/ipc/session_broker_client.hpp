#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <sys/types.h>

#include "smithos/core/error.hpp"
#include "smithos/ipc/logind_session.hpp"
#include "smithos/ipc/session_broker_protocol.hpp"

namespace smithos::ipc::session_broker {

// Connect only to the endpoint derived from a logind-verified session.
// The backend identity and broker identity are checked against kernel credentials.
smithos::core::Result<int> connectToVerifiedSessionBroker(
    const VerifiedUserSession& session,
    uid_t expectedBackendUid = 0);

// Exchange exactly one typed request/response on an already authenticated
// SOCK_SEQPACKET connection. A mismatched response ID is a protocol failure.
smithos::core::Result<pid_t> requestLaunch(
    int connectedSocket, const LaunchRequest& request, int timeoutMilliseconds = 5000);

// Complete backend operation: authenticate the session broker, submit the
// approved executable/argv, verify the response, and close the connection.
smithos::core::Result<pid_t> launchInVerifiedSession(
    const VerifiedUserSession& session,
    const std::string& executable,
    const std::vector<std::string>& arguments,
    uid_t expectedBackendUid = 0,
    uint32_t* brokerRequestId = nullptr);

} // namespace smithos::ipc::session_broker
