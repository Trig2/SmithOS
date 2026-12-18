#include "smithos/ipc/session_broker_server.hpp"

#include <cerrno>
#include <spawn.h>
#include <string>
#include <vector>
#include <unistd.h>

#include "smithos/ipc/session_broker_protocol.hpp"

extern char** environ;

namespace smithos::ipc::session_broker {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

SmithError serverError(int code, const char* message) {
    return SmithError(ErrorCategory::Ipc, code, message);
}
} // namespace

Result<void> handleLaunchConnection(int clientSocket, uid_t trustedBackendUid) {
    if (clientSocket < 0)
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, EBADF,
                                       "invalid session broker client socket"));
    if (geteuid() == 0)
        return Result<void>(SmithError(ErrorCategory::Permission, EPERM,
                                       "session broker must never run as root"));

    auto peer = getPeerCredentials(clientSocket);
    if (!peer.ok()) return Result<void>(peer.error());
    if (peer.value().userId != trustedBackendUid)
        return Result<void>(SmithError(ErrorCategory::Permission, EACCES,
                                       "untrusted session broker client UID"));

    auto packet = receivePacket(clientSocket);
    if (!packet.ok()) return Result<void>(packet.error());
    auto request = decodeLaunchRequest(packet.value());
    if (!request.ok()) return Result<void>(request.error());

    // argv[0] is the executable path. No shell, PATH lookup, or caller-provided
    // environment is involved; posix_spawn receives the broker's session env.
    std::vector<char*> argv;
    argv.reserve(request.value().arguments.size() + 2);
    argv.push_back(const_cast<char*>(request.value().executable.c_str()));
    for (auto& argument : request.value().arguments)
        argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);

    pid_t child = -1;
    const int spawnError = posix_spawn(
        &child, request.value().executable.c_str(), nullptr, nullptr,
        argv.data(), environ);

    LaunchResponse response;
    response.requestId = request.value().requestId;
    if (spawnError != 0) {
        response.errorCode = spawnError;
        response.processId = -1;
    } else {
        response.errorCode = 0;
        response.processId = static_cast<int32_t>(child);
    }

    auto encoded = encodeLaunchResponse(response);
    if (!encoded.ok()) return Result<void>(encoded.error());
    return sendPacket(clientSocket, encoded.value());
}

} // namespace smithos::ipc::session_broker
