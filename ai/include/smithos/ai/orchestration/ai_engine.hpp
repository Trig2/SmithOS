#pragma once

#include <string>
#include <vector>
#include <map>
#include <optional>
#include <chrono>
#include <memory>

#include "smithos/core/error.hpp"
#include "smithos/core/types.hpp"
#include "smithos/ai/providers/provider_manager.hpp"
#include "smithos/ai/conversations/conversation_engine.hpp"
#include "smithos/ai/memory/memory_engine.hpp"
#include "smithos/ai/planning/task_planner.hpp"
#include "smithos/ai/execution/execution_engine.hpp"
#include "smithos/storage/database.hpp"

namespace smithos::ai {

struct AIRequest {
    std::string prompt;
    std::string sessionId;
    std::vector<std::string> availableTools;
    bool requireConfirmation = false;
    std::map<std::string, std::string> metadata;
};

struct AIResponse {
    std::string text;
    std::string sessionId;
    std::vector<Task> tasks;
    std::vector<ToolResult> toolResults;
    bool requiresConfirmation = false;
    bool completed = false;
    Timestamp timestamp;
};

class AIEngine {
public:
    AIEngine(std::shared_ptr<smithos::storage::Database> db);
    ~AIEngine() = default;

    AIEngine(const AIEngine&) = delete;
    AIEngine& operator=(const AIEngine&) = delete;

    Result<void> initialize();
    Result<AIResponse> processRequest(const AIRequest& request);
    Result<GenerationResponse> generateResponse(const GenerationRequest& request);
    Result<void> registerToolHandler(const std::string& toolName,
                                      std::function<Result<std::string>(const std::map<std::string, std::string>&)> handler);

    std::shared_ptr<ModelProviderManager> providerManager() { return providerManager_; }
    std::shared_ptr<ConversationEngine> conversationEngine() { return conversationEngine_; }
    std::shared_ptr<MemoryEngine> memoryEngine() { return memoryEngine_; }
    std::shared_ptr<TaskPlanner> taskPlanner() { return taskPlanner_; }
    std::shared_ptr<ExecutionEngine> executionEngine() { return executionEngine_; }

    bool isHealthy() const;

private:
    std::shared_ptr<smithos::storage::Database> db_;
    std::shared_ptr<ModelProviderManager> providerManager_;
    std::shared_ptr<ConversationEngine> conversationEngine_;
    std::shared_ptr<MemoryEngine> memoryEngine_;
    std::shared_ptr<TaskPlanner> taskPlanner_;
    std::shared_ptr<ExecutionEngine> executionEngine_;
    bool initialized_ = false;
};

}
