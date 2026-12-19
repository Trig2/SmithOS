#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

#include "smithos/runtime/application_runtime_types.hpp"

namespace smithos::runtime {

// Thread-safe, bounded snapshot registry. Refresh is transactional: invalid or
// duplicate entries reject the whole snapshot and leave the previous one intact.
class ApplicationRegistry {
public:
    static constexpr std::size_t kMaximumApplications = 10000;
    static constexpr std::size_t kMaximumDisplayNameBytes = 512;
    static constexpr std::size_t kMaximumDesktopPathBytes = 4096;

    smithos::core::Result<std::uint64_t> replaceSnapshot(
        std::vector<ApplicationMetadata> applications) {
        if (applications.size() > kMaximumApplications) {
            return invalid("application snapshot exceeds the registry limit");
        }

        std::map<std::string, ApplicationMetadata> next;
        for (auto& application : applications) {
            const std::string id = application.id.value();
            if (application.displayName.empty() ||
                application.displayName.size() > kMaximumDisplayNameBytes ||
                application.desktopFilePath.empty() ||
                application.desktopFilePath.size() > kMaximumDesktopPathBytes ||
                application.desktopFilePath.front() != '/') {
                return invalid("application metadata contains invalid display name or desktop path");
            }
            application.revision = 0;
            if (!next.emplace(id, std::move(application)).second) {
                return invalid("application snapshot contains a duplicate application ID");
            }
        }

        std::unique_lock lock(mutex_);
        if (generation_ == std::numeric_limits<std::uint64_t>::max()) {
            return smithos::core::Result<std::uint64_t>(smithos::core::SmithError(
                smithos::core::ErrorCategory::Service, 0,
                "application registry generation exhausted"));
        }
        const std::uint64_t nextGeneration = generation_ + 1;
        for (auto& [id, metadata] : next) {
            metadata.revision = nextGeneration;
        }
        applications_.swap(next);
        generation_ = nextGeneration;
        return smithos::core::Result<std::uint64_t>(generation_);
    }

    smithos::core::Result<ApplicationMetadata> find(const ApplicationId& id) const {
        std::shared_lock lock(mutex_);
        const auto found = applications_.find(id.value());
        if (found == applications_.end()) {
            return smithos::core::Result<ApplicationMetadata>(smithos::core::SmithError(
                smithos::core::ErrorCategory::NotFound, 0,
                "application is not present in the runtime registry"));
        }
        return smithos::core::Result<ApplicationMetadata>(found->second);
    }

    std::vector<ApplicationMetadata> snapshot() const {
        std::shared_lock lock(mutex_);
        std::vector<ApplicationMetadata> result;
        result.reserve(applications_.size());
        for (const auto& [id, metadata] : applications_) {
            result.push_back(metadata);
        }
        return result;
    }

    std::size_t size() const {
        std::shared_lock lock(mutex_);
        return applications_.size();
    }

    std::uint64_t generation() const {
        std::shared_lock lock(mutex_);
        return generation_;
    }

private:
    static smithos::core::Result<std::uint64_t> invalid(const char* message) {
        return smithos::core::Result<std::uint64_t>(smithos::core::SmithError(
            smithos::core::ErrorCategory::InvalidArgument, 0, message));
    }

    mutable std::shared_mutex mutex_;
    std::map<std::string, ApplicationMetadata> applications_;
    std::uint64_t generation_ = 0;
};

} // namespace smithos::runtime
