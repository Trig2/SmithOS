#include "smithos/core/backend.hpp"

#include <algorithm>

#include "smithos/core/logging.hpp"

namespace smithos::core {
namespace {

SmithError lifecycleError(const std::string& message) {
    return SmithError(ErrorCategory::Service, 0, message);
}

void orderServicesForStartup(std::vector<std::shared_ptr<Service>>& services) {
    std::stable_sort(services.begin(), services.end(),
        [](const auto& left, const auto& right) {
            return left->startupOrder() < right->startupOrder();
        });
}

}

Backend& Backend::instance() {
    static Backend backend;
    return backend;
}

Result<void> Backend::initialize() {
    std::lock_guard<std::mutex> lifecycleLock(lifecycle_mutex_);

    std::vector<std::shared_ptr<Service>> services;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (running_) {
            return Result<void>(lifecycleError("cannot initialize a running backend"));
        }
        if (initialized_) {
            return Result<void>(SmithError::Ok());
        }
        for (const auto& [id, service] : services_) {
            services.push_back(service);
        }
    }
    orderServicesForStartup(services);

    std::vector<std::shared_ptr<Service>> initializedServices;
    for (const auto& service : services) {
        service->setState(ServiceState::Starting);
        auto result = service->initialize();
        if (!result.ok()) {
            service->setState(ServiceState::Failed);
            SMITHOS_ERROR("core", "failed to initialize service '" + service->id() +
                                  "': " + result.error().message());
            auto failedServiceCleanup = service->shutdown();
            if (!failedServiceCleanup.ok()) {
                SMITHOS_WARN("core", "cleanup failed for partially initialized service '" +
                                      service->id() + "': " +
                                      failedServiceCleanup.error().message());
            }

            for (auto it = initializedServices.rbegin(); it != initializedServices.rend(); ++it) {
                auto shutdownResult = (*it)->shutdown();
                if (!shutdownResult.ok()) {
                    SMITHOS_WARN("core", "rollback shutdown failed for service '" +
                                          (*it)->id() + "': " +
                                          shutdownResult.error().message());
                }
                (*it)->setState(ServiceState::Stopped);
            }
            return Result<void>(result.error());
        }

        initializedServices.push_back(service);
        service->setState(ServiceState::Stopped);
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        initialized_ = true;
    }
    return Result<void>(SmithError::Ok());
}

Result<void> Backend::start() {
    std::lock_guard<std::mutex> lifecycleLock(lifecycle_mutex_);

    std::vector<std::shared_ptr<Service>> services;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (running_) {
            return Result<void>(SmithError::Ok());
        }
        if (!initialized_) {
            return Result<void>(lifecycleError("backend must be initialized before start"));
        }
        for (const auto& [id, service] : services_) {
            services.push_back(service);
        }
    }
    orderServicesForStartup(services);

    std::vector<std::shared_ptr<Service>> startedServices;
    for (const auto& service : services) {
        service->setState(ServiceState::Starting);
        auto result = service->start();
        if (!result.ok()) {
            service->setState(ServiceState::Failed);
            SMITHOS_ERROR("core", "failed to start service '" + service->id() +
                                  "': " + result.error().message());
            auto failedServiceCleanup = service->stop();
            if (!failedServiceCleanup.ok()) {
                SMITHOS_WARN("core", "cleanup failed for partially started service '" +
                                      service->id() + "': " +
                                      failedServiceCleanup.error().message());
            }

            for (auto it = startedServices.rbegin(); it != startedServices.rend(); ++it) {
                auto stopResult = (*it)->stop();
                if (!stopResult.ok()) {
                    SMITHOS_WARN("core", "rollback stop failed for service '" +
                                          (*it)->id() + "': " +
                                          stopResult.error().message());
                }
                (*it)->setState(ServiceState::Stopped);
            }
            return Result<void>(result.error());
        }

        startedServices.push_back(service);
        service->setState(ServiceState::Running);
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        running_ = true;
    }
    SMITHOS_INFO("core", "smithos backend started");
    return Result<void>(SmithError::Ok());
}

Result<void> Backend::stop() {
    std::lock_guard<std::mutex> lifecycleLock(lifecycle_mutex_);

    std::vector<std::shared_ptr<Service>> services;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!running_) {
            return Result<void>(SmithError::Ok());
        }
        for (const auto& [id, service] : services_) {
            services.push_back(service);
        }
    }
    orderServicesForStartup(services);

    SmithError firstError;
    bool hasError = false;
    for (auto it = services.rbegin(); it != services.rend(); ++it) {
        const auto& service = *it;
        service->setState(ServiceState::Stopping);
        auto result = service->stop();
        if (!result.ok()) {
            service->setState(ServiceState::Failed);
            if (!hasError) {
                firstError = result.error();
                hasError = true;
            }
            SMITHOS_WARN("core", "failed to stop service '" + service->id() +
                                "': " + result.error().message());
        } else {
            service->setState(ServiceState::Stopped);
        }
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        running_ = false;
    }
    SMITHOS_INFO("core", "smithos backend stopped");

    return hasError ? Result<void>(firstError) : Result<void>(SmithError::Ok());
}

Result<void> Backend::shutdown() {
    std::lock_guard<std::mutex> lifecycleLock(lifecycle_mutex_);

    std::vector<std::shared_ptr<Service>> services;
    bool wasRunning = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        wasRunning = running_;
        if (!initialized_ && !running_) {
            return Result<void>(SmithError::Ok());
        }
        for (const auto& [id, service] : services_) {
            services.push_back(service);
        }
    }
    orderServicesForStartup(services);

    SmithError firstError;
    bool hasError = false;

    if (wasRunning) {
        for (auto it = services.rbegin(); it != services.rend(); ++it) {
            (*it)->setState(ServiceState::Stopping);
            auto result = (*it)->stop();
            if (!result.ok()) {
                (*it)->setState(ServiceState::Failed);
                if (!hasError) {
                    firstError = result.error();
                    hasError = true;
                }
                SMITHOS_WARN("core", "failed to stop service '" + (*it)->id() +
                                    "': " + result.error().message());
            } else {
                (*it)->setState(ServiceState::Stopped);
            }
        }
    }

    for (auto it = services.rbegin(); it != services.rend(); ++it) {
        auto result = (*it)->shutdown();
        if (!result.ok()) {
            (*it)->setState(ServiceState::Failed);
            if (!hasError) {
                firstError = result.error();
                hasError = true;
            }
            SMITHOS_WARN("core", "failed to shut down service '" + (*it)->id() +
                                "': " + result.error().message());
        } else {
            (*it)->setState(ServiceState::Stopped);
        }
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        initialized_ = false;
        running_ = false;
    }

    return hasError ? Result<void>(firstError) : Result<void>(SmithError::Ok());
}

Result<void> Backend::registerService(std::shared_ptr<Service> service) {
    if (!service) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "cannot register a null service"));
    }

    std::lock_guard<std::mutex> lifecycleLock(lifecycle_mutex_);
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_ || running_) {
        return Result<void>(lifecycleError("cannot register services after backend initialization"));
    }

    const std::string& id = service->id();
    if (services_.find(id) != services_.end()) {
        return Result<void>(lifecycleError("service already registered: " + id));
    }
    services_.emplace(id, std::move(service));
    return Result<void>(SmithError::Ok());
}

Result<void> Backend::unregisterService(const std::string& id) {
    std::lock_guard<std::mutex> lifecycleLock(lifecycle_mutex_);
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_ || running_) {
        return Result<void>(lifecycleError("cannot unregister services after backend initialization"));
    }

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
    return it == services_.end() ? nullptr : it->second;
}

std::vector<std::shared_ptr<Service>> Backend::services() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::shared_ptr<Service>> list;
    list.reserve(services_.size());
    for (const auto& [id, service] : services_) {
        list.push_back(service);
    }
    return list;
}

bool Backend::isRunning() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return running_;
}

}
