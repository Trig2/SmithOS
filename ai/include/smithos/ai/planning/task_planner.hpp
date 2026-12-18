#pragma once

#include <string>
#include <vector>
#include <map>
#include <optional>
#include <chrono>
#include <functional>

#include "smithos/core/error.hpp"
#include "smithos/core/types.hpp"

namespace smithos::ai {

enum class TaskStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
};

enum class TaskPriority {
    Low,
    Normal,
    High,
    Critical,
};

struct TaskDependency {
    std::string taskId;
    bool required;  // If true, this task must complete before dependent can start
};

struct Task {
    std::string id;
    std::string name;
    std::string description;
    TaskStatus status = TaskStatus::Pending;
    TaskPriority priority = TaskPriority::Normal;
    std::vector<TaskDependency> dependencies;
    std::string toolName;
    std::map<std::string, std::string> toolArguments;
    std::string result;
    std::string error;
    Timestamp createdAt;
    Timestamp startedAt;
    Timestamp completedAt;
    int progress = 0;
    bool cancellable = true;
};

struct ExecutionPlan {
    std::string id;
    std::string description;
    std::vector<Task> tasks;
    Timestamp createdAt;
    TaskStatus overallStatus = TaskStatus::Pending;
};

class TaskPlanner {
public:
    TaskPlanner();
    ~TaskPlanner() = default;

    TaskPlanner(const TaskPlanner&) = delete;
    TaskPlanner& operator=(const TaskPlanner&) = delete;

    Result<ExecutionPlan> createPlan(const std::string& request, const std::vector<std::string>& availableTools);
    Result<Task> addTask(ExecutionPlan& plan, const Task& task);
    Result<void> updateTaskStatus(const std::string& planId, const std::string& taskId, TaskStatus status);
    Result<ExecutionPlan> getPlan(const std::string& planId);
    Result<std::vector<Task>> getReadyTasks(const std::string& planId);
    Result<bool> allTasksComplete(const std::string& planId);
    Result<void> cancelTask(const std::string& planId, const std::string& taskId);

private:
    std::map<std::string, ExecutionPlan> plans_;
    mutable std::mutex mutex_;
    std::string generateId();
};

}
