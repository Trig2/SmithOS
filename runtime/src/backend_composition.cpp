#include "smithos/runtime/backend_composition.hpp"

#include "smithos/managers/application_manager.hpp"
#include "smithos/managers/filesystem_manager.hpp"
#include "smithos/managers/hardware_monitor.hpp"
#include "smithos/managers/network_manager.hpp"
#include "smithos/managers/power_manager.hpp"
#include "smithos/managers/process_manager.hpp"
#include "smithos/managers/service_manager.hpp"
#include "smithos/security/security_runtime.hpp"

namespace smithos::runtime {

std::vector<std::shared_ptr<smithos::core::Service>>
BackendComposition::createDefaultServices() {
    // SecurityRuntime is registered first for clarity; Backend additionally
    // enforces startupOrder so dependency order does not rely on this sequence.
    return {
        std::make_shared<smithos::security::SecurityRuntime>(),
        std::make_shared<smithos::managers::FilesystemManager>(),
        std::make_shared<smithos::managers::ApplicationManager>(),
        std::make_shared<smithos::managers::ProcessManager>(),
        std::make_shared<smithos::managers::ServiceManager>(),
        std::make_shared<smithos::managers::HardwareMonitor>(),
        std::make_shared<smithos::managers::NetworkManager>(),
        std::make_shared<smithos::managers::PowerManager>()
    };
}

smithos::core::Result<void> BackendComposition::registerDefaultServices(
    smithos::core::Backend& backend) {
    const auto services = createDefaultServices();
    std::vector<std::string> registeredIds;
    registeredIds.reserve(services.size());

    for (const auto& service : services) {
        auto result = backend.registerService(service);
        if (!result.ok()) {
            // Registration is transactional while Backend is still uninitialized.
            for (auto it = registeredIds.rbegin(); it != registeredIds.rend(); ++it) {
                (void)backend.unregisterService(*it);
            }
            return result;
        }
        registeredIds.push_back(service->id());
    }

    return {};
}

} // namespace smithos::runtime
