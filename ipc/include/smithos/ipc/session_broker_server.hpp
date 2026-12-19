#pragma once

#include <sys/types.h>

#include "smithos/core/error.hpp"

namespace smithos::ipc::session_broker {

// Handles exactly one already-accepted SOCK_SEQPACKET connection. The broker
// must run as an unprivileged user; only a peer with trustedBackendUid may ask
// it to launch. The caller owns and closes clientSocket.
smithos::core::Result<void> handleLaunchConnection(
    int clientSocket, uid_t trustedBackendUid);


// Runs a sequential, bounded accept loop. shutdownFd must be a readable
// eventfd/pipe descriptor; writing to it requests graceful shutdown. The
// listener and shutdown descriptors remain owned by the caller.
smithos::core::Result<void> runSessionBroker(
    int listenerSocket, uid_t trustedBackendUid, int shutdownFd);

} // namespace smithos::ipc::session_broker
