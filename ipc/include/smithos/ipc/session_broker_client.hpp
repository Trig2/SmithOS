#pragma once

#include "smithos/core/error.hpp"
#include "smithos/ipc/logind_session.hpp"
#include "smithos/ipc/session_broker_protocol.hpp"

namespace smithos::ipc::session_broker {

// Connect only to the endpoint derived from a logind-verified session.
// The backend identity and broker identity are checked against kernel credentials.
smithos::core::Result<int> connectToVerifiedSessionBroker(
    const VerifiedUserSession& session,
    uid_t expectedBackendUid = 0);

} // namespace smithos::ipc::session_broker
