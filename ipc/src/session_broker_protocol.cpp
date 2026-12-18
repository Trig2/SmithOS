#include "smithos/ipc/session_broker_protocol.hpp"

#include <cerrno>
#include <cstring>
#include <limits>
#include <iterator>
#include <sys/socket.h>
#include <unistd.h>

namespace smithos::ipc::session_broker {
namespace {
using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

constexpr uint8_t kMagic[] = {'S', 'M', 'B', 'R'};
constexpr uint16_t kLaunchRequest = 1;
constexpr uint16_t kLaunchResponse = 2;
constexpr std::size_t kHeaderBytes = 24;

SmithError invalid(const char* message) {
    return SmithError(ErrorCategory::InvalidArgument, 0, message);
}
SmithError ipcError(const char* message) {
    return SmithError(ErrorCategory::Ipc, errno, message);
}
void put16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}
void put32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}
uint16_t get16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t get32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
void beginPacket(std::vector<uint8_t>& out, uint16_t operation,
                 uint32_t requestId, uint32_t status, uint32_t executableBytes,
                 uint32_t argumentCount) {
    out.insert(out.end(), std::begin(kMagic), std::end(kMagic));
    put16(out, kProtocolVersion);
    put16(out, operation);
    put32(out, requestId);
    put32(out, status);
    put32(out, executableBytes);
    put32(out, argumentCount);
}
bool validHeader(const std::vector<uint8_t>& packet, uint16_t operation) {
    return packet.size() >= kHeaderBytes &&
        std::memcmp(packet.data(), kMagic, sizeof(kMagic)) == 0 &&
        get16(packet.data() + 4) == kProtocolVersion &&
        get16(packet.data() + 6) == operation;
}
bool readString(const std::vector<uint8_t>& packet, std::size_t& offset,
                std::string& value, std::size_t maximum) {
    if (offset + 4 > packet.size()) return false;
    const uint32_t length = get32(packet.data() + offset);
    offset += 4;
    if (length > maximum || length > packet.size() - offset) return false;
    value.assign(reinterpret_cast<const char*>(packet.data() + offset), length);
    offset += length;
    return value.find('\0') == std::string::npos;
}
} // namespace

Result<std::vector<uint8_t>> encodeLaunchRequest(const LaunchRequest& request) {
    if (request.requestId == 0 || request.executable.empty() ||
        request.executable.front() != '/' ||
        request.executable.size() > kMaximumExecutableBytes ||
        request.executable.find('\0') != std::string::npos ||
        request.arguments.size() > kMaximumArgumentCount)
        return invalid("invalid launch request fields");

    std::size_t totalArguments = 0;
    for (const auto& arg : request.arguments) {
        if (arg.size() > kMaximumArgumentBytes ||
            arg.find('\0') != std::string::npos ||
            arg.size() > kMaximumTotalArgumentBytes - totalArguments)
            return invalid("launch arguments exceed protocol limits");
        totalArguments += arg.size();
    }

    std::vector<uint8_t> packet;
    packet.reserve(kHeaderBytes + request.executable.size() + totalArguments +
                   request.arguments.size() * 4 + 4);
    beginPacket(packet, kLaunchRequest, request.requestId, 0,
                static_cast<uint32_t>(request.executable.size()),
                static_cast<uint32_t>(request.arguments.size()));
    packet.insert(packet.end(), request.executable.begin(), request.executable.end());
    for (const auto& arg : request.arguments) {
        put32(packet, static_cast<uint32_t>(arg.size()));
        packet.insert(packet.end(), arg.begin(), arg.end());
    }
    if (packet.size() > kMaximumPacketBytes) return invalid("launch packet too large");
    return packet;
}

Result<LaunchRequest> decodeLaunchRequest(const std::vector<uint8_t>& packet) {
    if (packet.size() > kMaximumPacketBytes || !validHeader(packet, kLaunchRequest))
        return invalid("invalid launch packet header or size");
    const uint32_t executableBytes = get32(packet.data() + 16);
    const uint32_t argumentCount = get32(packet.data() + 20);
    if (get32(packet.data() + 12) != 0 || executableBytes == 0 ||
        executableBytes > kMaximumExecutableBytes ||
        argumentCount > kMaximumArgumentCount ||
        executableBytes > packet.size() - kHeaderBytes)
        return invalid("invalid launch packet lengths");

    LaunchRequest request;
    request.requestId = get32(packet.data() + 8);
    if (request.requestId == 0) return invalid("invalid request identifier");
    request.executable.assign(reinterpret_cast<const char*>(packet.data() + kHeaderBytes),
                              executableBytes);
    if (request.executable.front() != '/' ||
        request.executable.find('\0') != std::string::npos)
        return invalid("executable must be an absolute path without NUL bytes");

    std::size_t offset = kHeaderBytes + executableBytes;
    std::size_t totalArguments = 0;
    request.arguments.reserve(argumentCount);
    for (uint32_t i = 0; i < argumentCount; ++i) {
        std::string arg;
        if (!readString(packet, offset, arg, kMaximumArgumentBytes) ||
            arg.size() > kMaximumTotalArgumentBytes - totalArguments)
            return invalid("invalid or oversized launch argument");
        totalArguments += arg.size();
        request.arguments.push_back(std::move(arg));
    }
    if (offset != packet.size()) return invalid("trailing bytes in launch packet");
    return request;
}

Result<std::vector<uint8_t>> encodeLaunchResponse(const LaunchResponse& response) {
    if (response.requestId == 0 || response.errorCode < 0 ||
        (response.errorCode == 0 && response.processId <= 0) ||
        (response.errorCode != 0 && response.processId != -1))
        return invalid("invalid launch response fields");
    std::vector<uint8_t> packet;
    packet.reserve(kHeaderBytes);
    beginPacket(packet, kLaunchResponse, response.requestId,
                static_cast<uint32_t>(response.errorCode), 0,
                static_cast<uint32_t>(response.processId));
    return packet;
}

Result<LaunchResponse> decodeLaunchResponse(const std::vector<uint8_t>& packet) {
    if (packet.size() != kHeaderBytes || !validHeader(packet, kLaunchResponse) ||
        get32(packet.data() + 16) != 0)
        return invalid("invalid launch response packet");
    LaunchResponse response;
    response.requestId = get32(packet.data() + 8);
    response.errorCode = static_cast<int32_t>(get32(packet.data() + 12));
    response.processId = static_cast<int32_t>(get32(packet.data() + 20));
    if (response.requestId == 0 || response.errorCode < 0 ||
        (response.errorCode == 0 && response.processId <= 0) ||
        (response.errorCode != 0 && response.processId != -1))
        return invalid("invalid launch response values");
    return response;
}

Result<PeerCredentials> getPeerCredentials(int socketFd) {
    if (socketFd < 0) return invalid("invalid socket descriptor");
    struct ucred credentials {};
    socklen_t length = sizeof(credentials);
    if (getsockopt(socketFd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0)
        return ipcError("could not obtain kernel peer credentials");
    if (length != sizeof(credentials) || credentials.pid <= 0)
        return SmithError(ErrorCategory::Permission, 0, "incomplete peer credentials");
    return PeerCredentials{credentials.pid, credentials.uid, credentials.gid};
}

Result<void> requirePeerUid(int socketFd, uid_t expectedUid) {
    auto credentials = getPeerCredentials(socketFd);
    if (!credentials.ok()) return Result<void>(credentials.error());
    if (credentials.value().userId != expectedUid)
        return Result<void>(SmithError(ErrorCategory::Permission, 0,
                                       "session broker peer UID mismatch"));
    return Result<void>();
}


namespace {
Result<void> requireSeqPacketSocket(int socketFd) {
    if (socketFd < 0) return Result<void>(invalid("invalid socket descriptor"));
    int type = 0;
    socklen_t length = sizeof(type);
    if (getsockopt(socketFd, SOL_SOCKET, SO_TYPE, &type, &length) != 0)
        return Result<void>(ipcError("could not inspect socket type"));
    if (length != sizeof(type) || type != SOCK_SEQPACKET)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
                                       "session broker requires SOCK_SEQPACKET"));
    return Result<void>();
}
} // namespace

Result<void> sendPacket(int socketFd, const std::vector<uint8_t>& packet) {
    auto socketCheck = requireSeqPacketSocket(socketFd);
    if (!socketCheck.ok()) return socketCheck;
    if (packet.empty() || packet.size() > kMaximumPacketBytes)
        return Result<void>(invalid("packet is empty or exceeds protocol limit"));

    ssize_t sent;
    do {
        sent = send(socketFd, packet.data(), packet.size(), MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) return Result<void>(ipcError("session broker packet send failed"));
    if (static_cast<std::size_t>(sent) != packet.size())
        return Result<void>(SmithError(ErrorCategory::Ipc, EIO,
                                       "session broker packet was not sent atomically"));
    return Result<void>();
}

Result<std::vector<uint8_t>> receivePacket(int socketFd) {
    auto socketCheck = requireSeqPacketSocket(socketFd);
    if (!socketCheck.ok()) return Result<std::vector<uint8_t>>(socketCheck.error());

    std::vector<uint8_t> packet(kMaximumPacketBytes);
    struct iovec iov {};
    iov.iov_base = packet.data();
    iov.iov_len = packet.size();
    struct msghdr message {};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;

    ssize_t received;
    do {
        received = recvmsg(socketFd, &message, MSG_TRUNC);
    } while (received < 0 && errno == EINTR);
    if (received < 0) return Result<std::vector<uint8_t>>(ipcError("session broker packet receive failed"));
    if (received == 0)
        return Result<std::vector<uint8_t>>(SmithError(ErrorCategory::Ipc, 0,
                                                       "session broker peer closed or sent an empty packet"));
    if ((message.msg_flags & MSG_TRUNC) != 0 ||
        static_cast<std::size_t>(received) > kMaximumPacketBytes)
        return Result<std::vector<uint8_t>>(SmithError(ErrorCategory::Ipc, EMSGSIZE,
                                                       "truncated or oversized session broker packet"));

    packet.resize(static_cast<std::size_t>(received));
    return packet;
}

} // namespace smithos::ipc::session_broker
