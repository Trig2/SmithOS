#include "smithos/core/backend.hpp"

#include <algorithm>

#include "smithos/core/logging.hpp"

namespace smithos::core {

Backend& Backend::instance() {
    static Backend backend;
    return backend;
}

Result<void> Backend::initialize() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (running_) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "backend already running"));
    }

    for (auto& [id, service] : services_) {
        auto res = service->initialize();
        if (!res.ok()) {
            SMITHOS_ERROR("core", "failed to initialize service '" + id + "': " +
                           res.error().message());
            return Result<void>(res.error());
        }
        service->setState(ServiceState::Running);
    }
    return Result<void>(SmithError::Ok());
}

Result<void> Backend::start() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (running_) {
        return Result<void>(SmithError::Ok());
    }
    running_ = true;
    SMITHOS_INFO("core", "smithos backend started");
    return Result<void>(SmithError::Ok());
}

Result<void> Backend::stop() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!running_) {
        return Result<void>(SmithError::Ok());
    }

    // Stop services in reverse registration order.
    for (auto it = services_.rbegin(); it != services_.rend(); ++it) {
        auto& service = it->second;
        service->setState(ServiceState::Stopping);
        auto res = service->stop();
        if (!res.ok()) {
            SMITHOS_WARN("core", "failed to stop service '" + service->id() + "': " +
                           res.error().message());
        }
        service->setState(ServiceState::Stopped);
    }

    running_ = false;
    SMITHOS_INFO("core", "smithos backend stopped");
    return Result<void>(SmithError::Ok());
}

Result<void> Backend::shutdown() {
    return stop();
}

Result<void> Backend::registerService(std::shared_ptr<Service> service) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string& id = service->id();
    if (services_.find(id) != services_.end()) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "service already registered: " + id));
    }
    services_.emplace(id, std::move(service));
    return Result<void>(SmithError::Ok());
}

Result<void> Backend::unregisterService(const std::string& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = services_.find(id);
    if (it == services_.end()) {
        return Result<void>(SmithError(ErrorCategory::NotFound, 0,
            "service not found: " + id));
    }
    services_.erase(it);
    return Result<void>(SmithError::Ok());
}

std::shared_ptr<Service> Backend::service(const std::string& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = services_.find(id);
    if (it == services_.end()) {
        return nullptr;
    }
    return it->second;
}

std::vector<std::shared_ptr<Service>> Backend::services() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::shared_ptr<Service>> list;
    list.reserve(services_.size());
    for (auto& [id, service] : services_) {
        list.push_back(service);
    }
    return list;
}

}
