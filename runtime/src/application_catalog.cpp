#include "smithos/runtime/application_catalog.hpp"

#include <set>
#include <string>
#include <utility>
#include <vector>

namespace smithos::runtime {

smithos::core::Result<std::uint64_t> refreshApplicationRegistry(
    smithos::managers::ApplicationManager& manager,
    ApplicationRegistry& registry) {
    auto discovered = manager.listApplications();
    if (!discovered.ok()) {
        return smithos::core::Result<std::uint64_t>(discovered.error());
    }

    std::set<std::string> seen;
    std::vector<ApplicationMetadata> metadata;
    metadata.reserve(discovered.value().size());

    for (const auto& application : discovered.value()) {
        // Discovery order is authoritative: local administrator overrides
        // precede distribution entries, so keep the first occurrence.
        if (seen.find(application.id) != seen.end()) continue;

        auto id = ApplicationId::parse(application.id);
        if (!id.ok()) {
            return smithos::core::Result<std::uint64_t>(id.error());
        }
        if (application.desktopFilePath.empty() ||
            application.desktopFilePath.front() != '/') {
            return smithos::core::Result<std::uint64_t>(smithos::core::SmithError(
                smithos::core::ErrorCategory::InvalidArgument, 0,
                "application discovery returned a non-absolute desktop path"));
        }

        const std::string displayName =
            application.name.empty() ? application.id : application.name;
        metadata.push_back(ApplicationMetadata{
            std::move(id.value()),
            displayName,
            application.desktopFilePath,
            !application.exec.empty(),
            0
        });
        seen.insert(application.id);
    }

    return registry.replaceSnapshot(std::move(metadata));
}

} // namespace smithos::runtime
