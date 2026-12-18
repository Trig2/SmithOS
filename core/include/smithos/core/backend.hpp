#pragma once

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <mutex>

#include "smithos/core/config.hpp"
#include "smithos/core/service.hpp"
#include "smithos/core/error.hpp"

namespace smithos::core {

class Backend {
public:
    static Backend& instance();

    Result<void> initialize();
    Result<void> start();
    Result<void> stop();
    Result<void> shutdown();

    Result<void> registerService(std::shared_ptr<Service> service);
    Result<void> unregisterService(const std::string& id);

    std::shared_ptr<Service> service(const std::string& id);
    std::vector<std::shared_ptr<Service>> services() const;

    Config& config() { return config_; }
    const Config& config() const { return config_; }

    bool isRunning() const { return running_; }

private:
    Backend() = default;
    ~Backend() = default;

    Backend(const Backend&) = delete;
    Backend& operator=(const Backend&) = delete;

    Config config_;
    std::map<std::string, std::shared_ptr<Service>> services_;
    mutable std::mutex mutex_;
    bool running_ = false;
};

}
