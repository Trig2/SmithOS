#pragma once

#include "smithos/ai/providers/model_provider.hpp"

#include <string>
#include <set>
#include <map>
#include <mutex>

namespace smithos::ai {

class LocalModelProvider : public ModelProvider {
public:
    LocalModelProvider();
    ~LocalModelProvider() override = default;

    LocalModelProvider(const LocalModelProvider&) = delete;
    LocalModelProvider& operator=(const LocalModelProvider&) = delete;

    std::string providerName() const override;
    ModelType providerType() const override;

    Result<std::vector<ModelInfo>> listModels() override;
    Result<ModelInfo> getModel(const std::string& modelId) override;
    Result<void> loadModel(const std::string& modelId) override;
    Result<void> unloadModel(const std::string& modelId) override;

    Result<GenerationResponse> generate(const GenerationRequest& request) override;

    bool isModelLoaded(const std::string& modelId) const override;
    bool isHealthy() const override;

private:
    std::map<std::string, ModelInfo> models_;
    std::set<std::string> loadedModels_;
    bool healthy_ = false;
};

}
