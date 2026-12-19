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

// Creates a listener bound to one logind session beneath
// $XDG_RUNTIME_DIR/smithos/sessions/<session-id>/.
smithos::core::Result<ListenerSocket> createUserSessionListener(
    const std::string& runtimeDirectory, const std::string& verifiedSessionId,
    uid_t expectedUid, int backlog = 16);

// Closes the descriptor and unlinks only the exact socket inode created above.
smithos::core::Result<void> closeUserSessionListener(ListenerSocket& listener);

} // namespace smithos::ipc::session_broker
