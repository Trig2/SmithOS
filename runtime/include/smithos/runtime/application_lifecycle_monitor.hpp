#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>

#include "smithos/runtime/application_execution_coordinator.hpp"

namespace smithos::runtime {

enum class ProcessIncarnationStatus {
    SameProcess,
    GoneOrReused,
    Unknown
};

class IProcessIncarnationProbe {
public:
    virtual ~IProcessIncarnationProbe() = default;
    virtual ProcessIncarnationStatus inspect(
        const ProcessIncarnation& expected) = 0;
};

// Reads the kernel-provided start-time field from /proc/<pid>/stat.
// Inaccessible or malformed procfs data is Unknown, never assumed exited.
class ProcfsProcessIncarnationProbe final : public IProcessIncarnationProbe {
public:
    ProcessIncarnationStatus inspect(
        const ProcessIncarnation& expected) override;
};

class ApplicationLifecycleMonitor {
public:
    static constexpr std::size_t kMaximumInspectionsPerPass = 256;

    ApplicationLifecycleMonitor(
        ApplicationExecutionCoordinator& coordinator,
        IProcessIncarnationProbe& probe);

    // Reconciles a bounded round-robin slice of Running/StopPending executions.
    // Unknown observations are retained for a later pass; PID reuse closes
    // only the old record. Repeated calls eventually visit every tracked item.
    std::size_t reconcile();

private:
    ApplicationExecutionCoordinator& coordinator_;
    IProcessIncarnationProbe& probe_;
    std::mutex cursorMutex_;
    std::size_t scanCursor_ = 0;
};

} // namespace smithos::runtime
