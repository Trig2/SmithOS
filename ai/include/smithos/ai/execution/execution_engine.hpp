#pragma once

#include <string>
#include <vector>
#include <map>
#include <optional>
#include <chrono>
#include <future>
#include <functional>

#include "smithos/core/error.hpp"
#include "smithos/core/types.hpp"
#include "smithos/ai/planning/task_planner.hpp"

namespace smithos::ai {

enum class ExecutionState {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
};

struct ExecutionProgress {
    std::string taskId;
    ExecutionState state;
    int progress;
    std::string message;
    Timestamp timestamp;
};

using ProgressCallback = std::function<void(const ExecutionProgress&)>;

struct ToolResult {
    std::string taskId;
    bool success;
    std::string output;
    std::string error;
    Timestamp timestamp;
};

class ExecutionEngine {
public:
    ExecutionEngine();
    ~ExecutionEngine() = default;

    ExecutionEngine(const ExecutionEngine&) = delete;
    ExecutionEngine& operator=(const ExecutionEngine&) = delete;

    Result<std::string> executeTask(const Task& task, ProgressCallback callback = nullptr);
    Result<void> cancelExecution(const std::string& executionId);
    Result<ToolResult> getResult(const std::string& executionId);
    Result<ExecutionState> getState(const std::string& executionId);
    Result<std::vector<std::string>> listActiveExecutions();

    void registerToolHandler(const std::string& toolName,
                             std::function<Result<std::string>(const std::map<std::string, std::string>&)> handler);

private:
    std::map<std::string, ExecutionState> executionStates_;
    std::map<std::string, ToolResult> executionResults_;
    std::map<std::string, ProgressCallback> progressCallbacks_;
    std::map<std::string, std::function<Result<std::string>(const std::map<std::string, std::string>&)>> toolHandlers_;
    std::map<std::string, std::future<ToolResult>> executionFutures_;
    mutable std::mutex mutex_;
    std::string generateId();
};

}
