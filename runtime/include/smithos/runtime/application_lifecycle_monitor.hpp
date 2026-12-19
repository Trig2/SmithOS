#pragma once

#include <cstddef>
#include <cstdint>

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
    ApplicationLifecycleMonitor(
        ApplicationExecutionCoordinator& coordinator,
        IProcessIncarnationProbe& probe);

    // Reconciles only Running/StopPending executions. Unknown observations
    // are retained for a later pass; a PID reuse closes only the old record.
    std::size_t reconcile();

private:
    ApplicationExecutionCoordinator& coordinator_;
    IProcessIncarnationProbe& probe_;
};

} // namespace smithos::runtime
