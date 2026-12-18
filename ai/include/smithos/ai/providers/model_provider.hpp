#pragma once

#include <string>
#include <vector>
#include <map>
#include <optional>
#include <chrono>

#include "smithos/core/error.hpp"
#include "smithos/core/types.hpp"

namespace smithos::ai {

enum class ModelType {
    Local,
    Cloud,
    Embedding,
};

enum class ModelCapability {
    Chat,
    Completion,
    Embedding,
    Code,
    FunctionCalling,
};

struct ModelInfo {
    std::string id;
    std::string name;
    ModelType type;
    std::vector<ModelCapability> capabilities;
    std::string provider;
    int contextWindow = 0;
    bool available = false;
};

struct GenerationRequest {
    std::string modelId;
    std::string prompt;
    std::vector<std::pair<std::string, std::string>> messages;
    int maxTokens = 1024;
    double temperature = 0.7;
    double topP = 0.9;
    bool stream = false;
    std::map<std::string, std::string> metadata;
};

struct GenerationResponse {
    std::string text;
    std::string modelId;
    int promptTokens = 0;
    int completionTokens = 0;
    int totalTokens = 0;
    Timestamp timestamp;
    std::map<std::string, std::string> metadata;
};

class ModelProvider {
public:
    virtual ~ModelProvider() = default;

    ModelProvider(const ModelProvider&) = delete;
    ModelProvider& operator=(const ModelProvider&) = delete;

    virtual std::string providerName() const = 0;
    virtual ModelType providerType() const = 0;

    virtual Result<std::vector<ModelInfo>> listModels() = 0;
    virtual Result<ModelInfo> getModel(const std::string& modelId) = 0;
    virtual Result<void> loadModel(const std::string& modelId) = 0;
    virtual Result<void> unloadModel(const std::string& modelId) = 0;

    virtual Result<GenerationResponse> generate(const GenerationRequest& request) = 0;

    virtual bool isModelLoaded(const std::string& modelId) const = 0;
    virtual bool isHealthy() const = 0;
};

}
