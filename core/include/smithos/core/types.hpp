#pragma once

#include <cstdint>
#include <string>
#include <chrono>

namespace smithos::core {

using ServiceId = std::string;
using Timestamp = std::chrono::system_clock::time_point;

enum class ServiceState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
    Error
};

enum class ErrorCategory {
    Unknown,
    Config,
    Io,
    Database,
    Ipc,
    Permission,
    Service,
    NotFound,
    InvalidArgument
};

inline std::string errorCategoryString(ErrorCategory category) {
    switch (category) {
        case ErrorCategory::Unknown: return "unknown";
        case ErrorCategory::Config: return "config";
        case ErrorCategory::Io: return "io";
        case ErrorCategory::Database: return "database";
        case ErrorCategory::Ipc: return "ipc";
        case ErrorCategory::Permission: return "permission";
        case ErrorCategory::Service: return "service";
        case ErrorCategory::NotFound: return "not_found";
        case ErrorCategory::InvalidArgument: return "invalid_argument";
    }
    return "unknown";
}

inline std::string serviceStateString(ServiceState state) {
    switch (state) {
        case ServiceState::Stopped: return "stopped";
        case ServiceState::Starting: return "starting";
        case ServiceState::Running: return "running";
        case ServiceState::Stopping: return "stopping";
        case ServiceState::Failed: return "failed";
        case ServiceState::Error: return "error";
    }
    return "unknown";
}

}
