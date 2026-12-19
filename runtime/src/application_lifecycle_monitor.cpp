#include "smithos/runtime/application_lifecycle_monitor.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <string>
#include <unistd.h>

namespace smithos::runtime {
namespace {

bool parseStartTime(const std::string& stat, std::uint64_t& startTime) {
    // comm is parenthesized and may itself contain spaces or ')'.
    const auto close = stat.rfind(')');
    if (close == std::string::npos || close + 1 >= stat.size()) return false;

    std::size_t cursor = close + 1;
    while (cursor < stat.size() && stat[cursor] == ' ') ++cursor;
    // Field 3 (state) through field 22 (starttime).
    for (unsigned field = 3; field <= 22; ++field) {
        const auto end = stat.find(' ', cursor);
        const auto tokenEnd = end == std::string::npos ? stat.size() : end;
        if (tokenEnd == cursor) return false;
        if (field == 22) {
            const auto parsed = std::from_chars(
                stat.data() + cursor, stat.data() + tokenEnd, startTime, 10);
            return parsed.ec == std::errc{} &&
                   parsed.ptr == stat.data() + tokenEnd && startTime != 0;
        }
        if (end == std::string::npos) return false;
        cursor = end + 1;
        while (cursor < stat.size() && stat[cursor] == ' ') ++cursor;
    }
    return false;
}

} // namespace

ProcessIncarnationStatus ProcfsProcessIncarnationProbe::inspect(
    const ProcessIncarnation& expected) {
    if (!expected.valid()) return ProcessIncarnationStatus::Unknown;

    const std::string path =
        "/proc/" + std::to_string(expected.pid) + "/stat";
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT || errno == ESRCH)
            ? ProcessIncarnationStatus::GoneOrReused
            : ProcessIncarnationStatus::Unknown;
    }

    std::array<char, 8192> buffer{};
    const ssize_t count = read(fd, buffer.data(), buffer.size());
    const int readError = errno;
    close(fd);
    if (count <= 0 || static_cast<std::size_t>(count) == buffer.size()) {
        if (count < 0 && (readError == ENOENT || readError == ESRCH))
            return ProcessIncarnationStatus::GoneOrReused;
        return ProcessIncarnationStatus::Unknown;
    }

    std::uint64_t observedStartTime = 0;
    const std::string stat(buffer.data(), static_cast<std::size_t>(count));
    if (!parseStartTime(stat, observedStartTime))
        return ProcessIncarnationStatus::Unknown;

    return observedStartTime == expected.startTimeTicks
        ? ProcessIncarnationStatus::SameProcess
        : ProcessIncarnationStatus::GoneOrReused;
}

ApplicationLifecycleMonitor::ApplicationLifecycleMonitor(
    ApplicationExecutionCoordinator& coordinator,
    IProcessIncarnationProbe& probe)
    : coordinator_(coordinator), probe_(probe) {}

std::size_t ApplicationLifecycleMonitor::reconcile() {
    const auto executions = coordinator_.snapshot();
    if (executions.empty()) {
        std::lock_guard<std::mutex> lock(cursorMutex_);
        scanCursor_ = 0;
        return 0;
    }

    std::size_t start = 0;
    std::size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(cursorMutex_);
        start = scanCursor_ % executions.size();
        count = std::min(kMaximumInspectionsPerPass, executions.size());
        scanCursor_ = (start + count) % executions.size();
    }

    std::size_t reconciled = 0;
    for (std::size_t offset = 0; offset < count; ++offset) {
        const auto& execution = executions[(start + offset) % executions.size()];
        if (execution.state != ApplicationExecutionState::Running &&
            execution.state != ApplicationExecutionState::StopPending)
            continue;
        if (!execution.process.valid()) continue;

        if (probe_.inspect(execution.process) !=
            ProcessIncarnationStatus::GoneOrReused)
            continue;

        auto result = coordinator_.markExitedIfSameProcess(
            execution.executionId, execution.process);
        if (result.ok()) ++reconciled;
    }
    return reconciled;
}

} // namespace smithos::runtime
