#pragma once

#include "smithos/ai/providers/model_provider.hpp"

#include <string>
#include <set>

namespace smithos::ai {

class CloudModelProvider : public ModelProvider {
public:
    CloudModelProvider();
    ~CloudModelProvider() override = default;

    CloudModelProvider(const CloudModelProvider&) = delete;
    CloudModelProvider& operator=(const CloudModelProvider&) = delete;

    void setApiKey(const std::string& apiKey);
    void setEndpoint(const std::string& endpoint);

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
    std::string apiKey_;
    std::string endpoint_;
    std::map<std::string, ModelInfo> models_;
    std::set<std::string> loadedModels_;
    bool healthy_ = false;
};

}
