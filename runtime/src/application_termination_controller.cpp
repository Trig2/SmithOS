#include "smithos/runtime/application_termination_controller.hpp"

#include <array>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>

namespace smithos::runtime {
namespace {
smithos::core::SmithError terminationError(
    smithos::core::ErrorCategory category, int code, const std::string& message) {
    return smithos::core::SmithError(category, code, message);
}

smithos::core::Result<std::uint64_t> processStartTime(pid_t pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return terminationError(
        smithos::core::ErrorCategory::Io, errno,
        "cannot inspect target process incarnation");
    std::array<char, 8192> data{};
    const ssize_t count = read(fd, data.data(), data.size());
    const int saved = errno;
    close(fd);
    if (count <= 0 || static_cast<std::size_t>(count) == data.size())
        return terminationError(smithos::core::ErrorCategory::Io,
            count < 0 ? saved : EIO, "cannot read complete process stat");
    const std::string stat(data.data(), static_cast<std::size_t>(count));
    const auto closeParen = stat.rfind(')');
    if (closeParen == std::string::npos)
        return terminationError(smithos::core::ErrorCategory::Io, EPROTO,
            "malformed process stat record");
    std::size_t cursor = closeParen + 1;
    while (cursor < stat.size() && stat[cursor] == ' ') ++cursor;
    for (unsigned field = 3; field <= 22; ++field) {
        const auto end = stat.find(' ', cursor);
        const auto tokenEnd = end == std::string::npos ? stat.size() : end;
        if (tokenEnd == cursor)
            return terminationError(smithos::core::ErrorCategory::Io, EPROTO,
                "malformed process stat fields");
        if (field == 22) {
            std::uint64_t value = 0;
            const auto parsed = std::from_chars(
                stat.data() + cursor, stat.data() + tokenEnd, value, 10);
            if (parsed.ec != std::errc{} ||
                parsed.ptr != stat.data() + tokenEnd || value == 0)
                return terminationError(smithos::core::ErrorCategory::Io, EPROTO,
                    "invalid process start-time field");
            return value;
        }
        if (end == std::string::npos)
            return terminationError(smithos::core::ErrorCategory::Io, EPROTO,
                "truncated process stat record");
        cursor = end + 1;
        while (cursor < stat.size() && stat[cursor] == ' ') ++cursor;
    }
    return terminationError(smithos::core::ErrorCategory::Io, EPROTO,
        "missing process start-time field");
}
}

smithos::core::Result<void> LinuxPidfdProcessTerminator::terminate(
    ProcessIncarnation expected, int signalNumber) {
    if (!expected.valid() || signalNumber <= 0 || signalNumber >= NSIG)
        return terminationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "termination requires a valid process incarnation and signal");
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
    const int pidfd = static_cast<int>(syscall(SYS_pidfd_open, expected.pid, 0));
    if (pidfd < 0)
        return terminationError(smithos::core::ErrorCategory::Io, errno,
            "failed to pin target process with pidfd");
    auto observed = processStartTime(expected.pid);
    if (!observed.ok() || observed.value() != expected.startTimeTicks) {
        const int code = observed.ok() ? ESTALE : observed.error().code();
        close(pidfd);
        return terminationError(smithos::core::ErrorCategory::Conflict, code,
            "refusing to signal an unverified or different process incarnation");
    }
    const int result = static_cast<int>(
        syscall(SYS_pidfd_send_signal, pidfd, signalNumber, nullptr, 0));
    const int saved = errno;
    close(pidfd);
    if (result != 0)
        return terminationError(smithos::core::ErrorCategory::Io, saved,
            "pidfd signal delivery failed");
    return {};
#else
    return terminationError(smithos::core::ErrorCategory::Service, ENOSYS,
        "safe process termination requires Linux pidfd support");
#endif
}

ApplicationTerminationController::ApplicationTerminationController(
    ApplicationExecutionCoordinator& coordinator,
    IApplicationProcessTerminator& terminator)
    : coordinator_(coordinator), terminator_(terminator) {}

smithos::core::Result<ApplicationExecutionHandle>
ApplicationTerminationController::terminate(
    std::uint64_t executionId, int signalNumber) {
    if (signalNumber <= 0 || signalNumber >= NSIG)
        return terminationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "invalid termination signal");
    auto current = coordinator_.find(executionId);
    if (!current.ok()) return current.error();
    if (current.value().state != ApplicationExecutionState::Running &&
        current.value().state != ApplicationExecutionState::StopPending)
        return terminationError(smithos::core::ErrorCategory::InvalidArgument,
            EINVAL, "only running or stop-pending executions can be terminated");
    if (!current.value().process.valid())
        return terminationError(smithos::core::ErrorCategory::Conflict, ESTALE,
            "execution has no verified process incarnation");

    auto pending = current.value();
    if (pending.state == ApplicationExecutionState::Running) {
        auto changed = coordinator_.markStopPending(executionId);
        if (!changed.ok()) return changed.error();
        pending = changed.value();
    }
    auto sent = terminator_.terminate(pending.process, signalNumber);
    if (!sent.ok()) return sent.error();
    return pending;
}
} // namespace smithos::runtime
