#pragma once

#include "smithos/runtime/application_execution_coordinator.hpp"
#include "smithos/security/security_runtime.hpp"

namespace smithos::runtime {

// Submits coordinator launches to the registered, typed application.launch
// approval operation. This adapter never executes application metadata or
// contacts the per-session broker; dispatch remains owned by SecurityRuntime.
class SecurityRuntimeApprovedApplicationLauncher final
    : public IApprovedApplicationLauncher {
public:
    explicit SecurityRuntimeApprovedApplicationLauncher(
        smithos::security::SecurityRuntime& securityRuntime);

    smithos::core::Result<ApprovedLaunchSubmission> requestLaunch(
        const ApplicationLaunchRequest& request,
        const smithos::ipc::DBusCallContext& verifiedRequester) override;

private:
    smithos::security::SecurityRuntime& securityRuntime_;
};

} // namespace smithos::runtime
