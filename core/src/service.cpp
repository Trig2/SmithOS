#include "smithos/core/service.hpp"

namespace smithos::core {

Service::Service(std::string id) : id_(std::move(id)) {}

void Service::setState(ServiceState state) {
    state_ = state;
}

}
