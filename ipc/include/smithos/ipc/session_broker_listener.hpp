#pragma once

#include <string>
#include <sys/types.h>
#include <sys/stat.h>

#include "smithos/core/error.hpp"

namespace smithos::ipc::session_broker {

struct ListenerSocket {
    int descriptor = -1;
    std::string path;
    dev_t device = 0;
    ino_t inode = 0;
};

// Creates $XDG_RUNTIME_DIR/smithos/session-broker.sock for the current,
// non-root user. The runtime directory and private subdirectory must be
// owned by expectedUid and inaccessible to group/other users.
smithos::core::Result<ListenerSocket> createUserSessionListener(
    const std::string& runtimeDirectory, uid_t expectedUid, int backlog = 16);

// Closes the descriptor and unlinks only the exact socket inode created above.
// A replaced path is never removed.
smithos::core::Result<void> closeUserSessionListener(ListenerSocket& listener);

} // namespace smithos::ipc::session_broker
