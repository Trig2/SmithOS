#pragma once

#include <sys/types.h>

#include "smithos/core/error.hpp"

namespace smithos::ipc::session_broker {

// Handles exactly one already-accepted SOCK_SEQPACKET connection. The broker
// must run as an unprivileged user; only a peer with trustedBackendUid may ask
// it to launch. The caller owns and closes clientSocket.
smithos::core::Result<void> handleLaunchConnection(
    int clientSocket, uid_t trustedBackendUid);

} // namespace smithos::ipc::session_broker
