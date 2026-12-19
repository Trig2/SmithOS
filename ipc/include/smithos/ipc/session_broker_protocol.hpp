#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <sys/types.h>

#include "smithos/core/error.hpp"

namespace smithos::ipc::session_broker {

inline constexpr uint16_t kProtocolVersion = 1;
inline constexpr std::size_t kMaximumPacketBytes = 64 * 1024;
inline constexpr std::size_t kMaximumExecutableBytes = 4096;
inline constexpr std::size_t kMaximumArgumentBytes = 4096;
inline constexpr std::size_t kMaximumArgumentCount = 128;
inline constexpr std::size_t kMaximumTotalArgumentBytes = 48 * 1024;

struct LaunchRequest {
    uint32_t requestId = 0;
    std::string executable;
    std::vector<std::string> arguments;
};

struct LaunchResponse {
    uint32_t requestId = 0;
    int32_t errorCode = 0;
    int32_t processId = -1;
};

struct PeerCredentials {
    pid_t processId = -1;
    uid_t userId = static_cast<uid_t>(-1);
    gid_t groupId = static_cast<gid_t>(-1);
};

// Wire messages are length-delimited binary packets. Identity/session fields are
// intentionally absent: the receiver must derive identity from kernel credentials.
smithos::core::Result<std::vector<uint8_t>> encodeLaunchRequest(const LaunchRequest& request);
smithos::core::Result<LaunchRequest> decodeLaunchRequest(const std::vector<uint8_t>& packet);
smithos::core::Result<std::vector<uint8_t>> encodeLaunchResponse(const LaunchResponse& response);
smithos::core::Result<LaunchResponse> decodeLaunchResponse(const std::vector<uint8_t>& packet);

// Linux SO_PEERCRED is authoritative; caller-supplied identity is never consulted.
smithos::core::Result<PeerCredentials> getPeerCredentials(int socketFd);
smithos::core::Result<void> requirePeerUid(int socketFd, uid_t expectedUid);

// Packet I/O is restricted to connected AF_UNIX SOCK_SEQPACKET sockets.
// Receive rejects empty, oversized, and truncated records rather than parsing
// a partial packet. Peer authentication remains an explicit caller responsibility.
smithos::core::Result<void> sendPacket(int socketFd, const std::vector<uint8_t>& packet);
smithos::core::Result<std::vector<uint8_t>> receivePacket(int socketFd);

} // namespace smithos::ipc::session_broker
