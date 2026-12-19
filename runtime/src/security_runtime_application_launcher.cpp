#include "smithos/runtime/security_runtime_application_launcher.hpp"

#include <utility>

namespace smithos::runtime {

SecurityRuntimeApprovedApplicationLauncher::
SecurityRuntimeApprovedApplicationLauncher(
    smithos::security::SecurityRuntime& securityRuntime)
    : securityRuntime_(securityRuntime) {}

smithos::core::Result<ApprovedLaunchSubmission>
SecurityRuntimeApprovedApplicationLauncher::requestLaunch(
    const ApplicationLaunchRequest& request,
    const smithos::ipc::DBusCallContext& verifiedRequester) {
    // ApplicationManager's trusted executor accepts exactly one string
    // argument: the stable application ID. Do not pass desktop Exec data,
    // correlation IDs, or caller-supplied identity fields to the executor.
    std::vector<smithos::ipc::DBusValue> arguments;
    arguments.emplace_back(request.applicationId.value());

    auto approval = securityRuntime_.requestApproval(
        verifiedRequester, "application.launch", arguments);
    if (!approval.ok()) {
        return smithos::core::Result<ApprovedLaunchSubmission>(approval.error());
    }

    return ApprovedLaunchSubmission{std::move(approval.value())};
}

} // namespace smithos::runtime
