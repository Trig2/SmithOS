#pragma once

#include <memory>
#include <vector>

#include "smithos/core/backend.hpp"
#include "smithos/core/service.hpp"

namespace smithos::runtime {

// Builds the default backend service graph. Construct services before backend
// initialization; Backend owns them after successful registration.
class BackendComposition final {
public:
    static std::vector<std::shared_ptr<smithos::core::Service>> createDefaultServices();
    static smithos::core::Result<void> registerDefaultServices(
        smithos::core::Backend& backend);
};

} // namespace smithos::runtime
