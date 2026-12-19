#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <sys/types.h>

#include "smithos/core/error.hpp"

namespace smithos::runtime {

// Stable desktop-entry identity. Construction is restricted to validated IDs;
// the accepted character set matches ApplicationManager's current policy.
class ApplicationId {
public:
    static smithos::core::Result<ApplicationId> parse(std::string value) {
        if (value.empty() || value.size() > 255 || value == "." || value == "..") {
            return smithos::core::Result<ApplicationId>(smithos::core::SmithError(
                smithos::core::ErrorCategory::InvalidArgument, 0,
                "application ID must contain 1 to 255 permitted characters"));
        }

        for (const unsigned char ch : value) {
            const bool permitted =
                (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
            if (!permitted) {
                return smithos::core::Result<ApplicationId>(smithos::core::SmithError(
                    smithos::core::ErrorCategory::InvalidArgument, 0,
                    "application ID contains a disallowed character"));
            }
        }

        return smithos::core::Result<ApplicationId>(ApplicationId(std::move(value)));
    }

    const std::string& value() const noexcept { return value_; }

    friend bool operator==(const ApplicationId& lhs, const ApplicationId& rhs) noexcept {
        return lhs.value_ == rhs.value_;
    }

    friend bool operator!=(const ApplicationId& lhs, const ApplicationId& rhs) noexcept {
        return !(lhs == rhs);
    }

private:
    explicit ApplicationId(std::string value) : value_(std::move(value)) {}
    std::string value_;
};

// Correlation IDs are opaque, bounded tokens. They are not authorization
// credentials and must never substitute for kernel-derived caller identity.
class LaunchCorrelationId {
public:
    static smithos::core::Result<LaunchCorrelationId> parse(std::string value) {
        if (value.empty() || value.size() > 128) {
            return smithos::core::Result<LaunchCorrelationId>(smithos::core::SmithError(
                smithos::core::ErrorCategory::InvalidArgument, 0,
                "launch correlation ID must contain 1 to 128 characters"));
        }

        for (const unsigned char ch : value) {
            const bool permitted =
                (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
            if (!permitted) {
                return smithos::core::Result<LaunchCorrelationId>(smithos::core::SmithError(
                    smithos::core::ErrorCategory::InvalidArgument, 0,
                    "launch correlation ID contains a disallowed character"));
            }
        }

        return smithos::core::Result<LaunchCorrelationId>(
            LaunchCorrelationId(std::move(value)));
    }

    const std::string& value() const noexcept { return value_; }

private:
    explicit LaunchCorrelationId(std::string value) : value_(std::move(value)) {}
    std::string value_;
};

// Runtime metadata deliberately excludes desktop Exec text. The registry
// retains identity and display/discovery facts; launch orchestration must
// re-read and validate the authoritative desktop entry before execution.
struct ApplicationMetadata {
    ApplicationId id;
    std::string displayName;
    std::string desktopFilePath;
    bool launchable = false;
    std::uint64_t revision = 0;
};

struct ApplicationLaunchRequest {
    ApplicationId applicationId;
    LaunchCorrelationId correlationId;
};

// A process incarnation is PID plus its kernel-derived start-time ticks.
// PID alone is never a durable execution identity.
struct ProcessIncarnation {
    pid_t pid = -1;
    std::uint64_t startTimeTicks = 0;

    bool valid() const noexcept { return pid > 1 && startTimeTicks != 0; }
};

enum class ApplicationExecutionState {
    LaunchPending,
    Starting,
    Running,
    StopPending,
    Exited,
    Failed
};

constexpr bool isTerminal(ApplicationExecutionState state) noexcept {
    return state == ApplicationExecutionState::Exited ||
           state == ApplicationExecutionState::Failed;
}

// Execution IDs are allocated by the runtime coordinator and remain stable
// even when the process has not yet been reported by the session broker.
struct ApplicationExecutionHandle {
    std::uint64_t executionId = 0;
    ApplicationId applicationId;
    LaunchCorrelationId correlationId;
    ApplicationExecutionState state = ApplicationExecutionState::LaunchPending;
    ProcessIncarnation process;
    std::uint32_t brokerRequestId = 0;
    std::string approvalRequestId;
    // UID of the daemon-verified requester; used to validate broker receipts
    // against the actual process owner before publishing Running state.
    std::uint32_t requesterUserId = 0;
};

// State changes are explicit. In particular, terminal states cannot be
// resurrected and a launch cannot skip broker acknowledgement/Starting.
constexpr bool canTransition(
    ApplicationExecutionState from,
    ApplicationExecutionState to) noexcept {
    switch (from) {
        case ApplicationExecutionState::LaunchPending:
            return to == ApplicationExecutionState::Starting ||
                   to == ApplicationExecutionState::Failed;
        case ApplicationExecutionState::Starting:
            return to == ApplicationExecutionState::Running ||
                   to == ApplicationExecutionState::Failed;
        case ApplicationExecutionState::Running:
            return to == ApplicationExecutionState::StopPending ||
                   to == ApplicationExecutionState::Exited ||
                   to == ApplicationExecutionState::Failed;
        case ApplicationExecutionState::StopPending:
            return to == ApplicationExecutionState::Exited ||
                   to == ApplicationExecutionState::Failed;
        case ApplicationExecutionState::Exited:
        case ApplicationExecutionState::Failed:
            return false;
    }
    return false;
}

} // namespace smithos::runtime
