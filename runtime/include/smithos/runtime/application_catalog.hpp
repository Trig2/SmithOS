#pragma once

#include <cstdint>

#include "smithos/core/error.hpp"
#include "smithos/managers/application_manager.hpp"
#include "smithos/runtime/application_registry.hpp"

namespace smithos::runtime {

// Refreshes the runtime registry from the manager's trusted discovery API.
// The manager's directory order defines precedence: /usr/local entries shadow
// /usr/share entries with the same desktop ID.
smithos::core::Result<std::uint64_t> refreshApplicationRegistry(
    smithos::managers::ApplicationManager& manager,
    ApplicationRegistry& registry);

} // namespace smithos::runtime
