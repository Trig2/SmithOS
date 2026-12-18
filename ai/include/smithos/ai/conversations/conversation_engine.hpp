#pragma once

#include <string>
#include <vector>
#include <map>
#include <optional>
#include <chrono>
#include <mutex>

#include "smithos/core/error.hpp"
#include "smithos/core/types.hpp"

namespace smithos::ai {

enum class MessageRole {
    System,
    User,
    Assistant,
    Tool,
};

struct ConversationMessage {
    MessageRole role;
    std::string content;
    Timestamp timestamp;
    std::map<std::string, std::string> metadata;
    std::string toolCallId;
    std::string toolName;
};

struct ConversationContext {
    std::string sessionId;
    std::string systemPrompt;
    std::vector<ConversationMessage> messages;
    int totalTokens = 0;
    Timestamp createdAt;
    Timestamp updatedAt;
    bool compressed = false;
};

class ConversationEngine {
public:
    ConversationEngine();
    ~ConversationEngine() = default;

    ConversationEngine(const ConversationEngine&) = delete;
    ConversationEngine& operator=(const ConversationEngine&) = delete;

    Result<std::string> createSession(const std::string& systemPrompt = "");
    Result<ConversationContext> getSession(const std::string& sessionId);
    Result<void> addMessage(const std::string& sessionId, const ConversationMessage& message);
    Result<std::vector<ConversationMessage>> getHistory(const std::string& sessionId, int limit = 50);
    Result<void> compressContext(const std::string& sessionId, int maxTokens);
    Result<void> deleteSession(const std::string& sessionId);
    Result<std::vector<std::string>> listSessions();

    int estimateTokens(const std::string& text) const;

private:
    std::map<std::string, ConversationContext> sessions_;
    mutable std::mutex mutex_;
};

}
