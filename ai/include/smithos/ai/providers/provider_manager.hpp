#pragma once

#include "smithos/ai/providers/model_provider.hpp"

#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include <map>

namespace smithos::ai {

class ModelProviderManager {
public:
    ModelProviderManager();
    ~ModelProviderManager() = default;

    ModelProviderManager(const ModelProviderManager&) = delete;
    ModelProviderManager& operator=(const ModelProviderManager&) = delete;

    Result<void> registerProvider(std::shared_ptr<ModelProvider> provider);
    Result<void> unregisterProvider(const std::string& providerName);

    Result<std::shared_ptr<ModelProvider>> getProvider(const std::string& providerName);
    Result<std::vector<ModelInfo>> listAllModels();
    Result<ModelInfo> getModel(const std::string& modelId);

    Result<void> loadModel(const std::string& modelId);
    Result<void> unloadModel(const std::string& modelId);
    Result<GenerationResponse> generate(const GenerationRequest& request);

    Result<std::string> selectBestModel(ModelCapability capability, ModelType type = ModelType::Local);

    bool providerExists(const std::string& providerName) const;
    bool isHealthy() const;

private:
    std::map<std::string, std::shared_ptr<ModelProvider>> providers_;
    mutable std::mutex mutex_;
    bool healthy_ = false;
};

}
