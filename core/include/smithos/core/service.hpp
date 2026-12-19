#pragma once

#include <string>

#include "smithos/core/types.hpp"
#include "smithos/core/error.hpp"

namespace smithos::core {

class Service {
public:
    explicit Service(std::string id);
    virtual ~Service() = default;

    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;
    Service(Service&&) = delete;
    Service& operator=(Service&&) = delete;

    const std::string& id() const { return id_; }
    ServiceState state() const { return state_; }

    void setState(ServiceState state);

    virtual Result<void> initialize() = 0;
    virtual Result<void> start() = 0;
    virtual Result<void> stop() = 0;
    virtual Result<void> shutdown() = 0;

    virtual bool isHealthy() const = 0;
    virtual std::string healthDetails() const { return ""; }

    // Lower values initialize/start earlier and stop/shut down later.
    // Services with no dependency requirements retain the default order.
    virtual int startupOrder() const { return 0; }

private:
    std::string id_;
    ServiceState state_ = ServiceState::Stopped;
};

}
