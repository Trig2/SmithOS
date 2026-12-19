#include "smithos/runtime/backend_composition.hpp"

#include "smithos/managers/application_manager.hpp"
#include "smithos/runtime/application_execution_runtime_service.hpp"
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
    auto security = std::make_shared<smithos::security::SecurityRuntime>();
    auto filesystem = std::make_shared<smithos::managers::FilesystemManager>();
    auto applications = std::make_shared<smithos::managers::ApplicationManager>();
    auto processes = std::make_shared<smithos::managers::ProcessManager>();
    auto services = std::make_shared<smithos::managers::ServiceManager>();
    auto hardware = std::make_shared<smithos::managers::HardwareMonitor>();
    auto network = std::make_shared<smithos::managers::NetworkManager>();
    auto power = std::make_shared<smithos::managers::PowerManager>();
    auto applicationRuntime = std::make_shared<ApplicationExecutionRuntimeService>(
        *applications, *security);

    // Every manager receives the same process-wide security runtime. The
    // runtime is initialized first, and managers register trusted executors
    // during their initialize() phase before the runtime starts.
    for (const auto& manager : {
             std::static_pointer_cast<smithos::managers::ManagerService>(filesystem),
             std::static_pointer_cast<smithos::managers::ManagerService>(applications),
             std::static_pointer_cast<smithos::managers::ManagerService>(processes),
             std::static_pointer_cast<smithos::managers::ManagerService>(services),
             std::static_pointer_cast<smithos::managers::ManagerService>(hardware),
             std::static_pointer_cast<smithos::managers::ManagerService>(network),
             std::static_pointer_cast<smithos::managers::ManagerService>(power)}) {
        manager->setSecurityRuntime(security.get());
    }

    return {security, filesystem, applications, processes, services, hardware, network, power,
            applicationRuntime};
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
