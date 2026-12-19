#pragma once

#include <signal.h>

#include "smithos/runtime/application_execution_coordinator.hpp"

namespace smithos::runtime {

class IApplicationProcessTerminator {
public:
    virtual ~IApplicationProcessTerminator() = default;
    virtual smithos::core::Result<void> terminate(
        ProcessIncarnation expected, int signalNumber) = 0;
};

class LinuxPidfdProcessTerminator final : public IApplicationProcessTerminator {
public:
    smithos::core::Result<void> terminate(
        ProcessIncarnation expected, int signalNumber) override;
};

class ApplicationTerminationController {
public:
    ApplicationTerminationController(
        ApplicationExecutionCoordinator& coordinator,
        IApplicationProcessTerminator& terminator);

    // Marks StopPending before signaling. A failed signal remains retryable.
    smithos::core::Result<ApplicationExecutionHandle> terminate(
        std::uint64_t executionId, int signalNumber = SIGTERM);

private:
    ApplicationExecutionCoordinator& coordinator_;
    IApplicationProcessTerminator& terminator_;
};

} // namespace smithos::runtime
