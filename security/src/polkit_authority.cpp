#include "smithos/security/polkit_authority.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <polkit/polkit.h>
#include <gio/gio.h>

#include <charconv>
#include <limits>
#include <string_view>
#include <sys/types.h>
#include <unistd.h>

namespace smithos::security {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

struct PolkitAuthority::Impl {
    PolkitAuthority* authority = nullptr;
    ::PolkitAuthority* polkitAuthority = nullptr;
    GCancellable* cancellable = nullptr;
};

PolkitAuthority::PolkitAuthority() : impl_(std::make_unique<Impl>()) {
    impl_->authority = this;
}

PolkitAuthority::~PolkitAuthority() {
    shutdown();
}

Result<void> PolkitAuthority::initialize() {
    if (impl_->polkitAuthority) {
        return Result<void>(SmithError::Ok());
    }

    if (impl_->cancellable) {
        g_object_unref(impl_->cancellable);
        impl_->cancellable = nullptr;
    }

    impl_->cancellable = g_cancellable_new();
    if (!impl_->cancellable) {
        return Result<void>(SmithError(ErrorCategory::Permission, 0,
            "failed to create polkit cancellable"));
    }

    GError* error = nullptr;
    impl_->polkitAuthority = polkit_authority_get_sync(impl_->cancellable, &error);
    if (error) {
        const std::string message = error->message ? error->message : "unknown polkit error";
        const int errorCode = error->code;
        g_error_free(error);
        g_object_unref(impl_->cancellable);
        impl_->cancellable = nullptr;
        return Result<void>(SmithError(ErrorCategory::Permission, errorCode, message));
    }

    if (!impl_->polkitAuthority) {
        g_object_unref(impl_->cancellable);
        impl_->cancellable = nullptr;
        return Result<void>(SmithError(ErrorCategory::Permission, 0,
            "failed to get polkit authority"));
    }

    SMITHOS_INFO("security", "PolkitAuthority initialized");
    return Result<void>(SmithError::Ok());
}

void PolkitAuthority::shutdown() {
    if (impl_->polkitAuthority) {
        g_object_unref(impl_->polkitAuthority);
        impl_->polkitAuthority = nullptr;
    }
    if (impl_->cancellable) {
        g_object_unref(impl_->cancellable);
        impl_->cancellable = nullptr;
    }
}

template <typename Integer>
static bool parseSubjectId(const std::string& value, Integer& parsed) {
    if (value.empty()) return false;
    Integer candidate{};
    const char* begin = value.data();
    const char* end = begin + value.size();
    const auto result = std::from_chars(begin, end, candidate, 10);
    if (result.ec != std::errc{} || result.ptr != end) return false;
    parsed = candidate;
    return true;
}

static PolkitSubject* createSubject(const std::string& subjectType,
                                    const std::string& subjectId) {
    if (subjectType == "unix-user") {
        uid_t uid = getuid();
        if (!subjectId.empty()) {
            unsigned long long parsed = 0;
            if (!parseSubjectId(subjectId, parsed) ||
                parsed > static_cast<unsigned long long>(std::numeric_limits<uid_t>::max())) {
                return nullptr;
            }
            uid = static_cast<uid_t>(parsed);
        }
        return POLKIT_SUBJECT(polkit_unix_user_new(uid));
    }

    if (subjectType == "unix-process") {
        pid_t pid = getpid();
        if (!subjectId.empty()) {
            unsigned long long parsed = 0;
            if (!parseSubjectId(subjectId, parsed) || parsed == 0 ||
                parsed > static_cast<unsigned long long>(std::numeric_limits<pid_t>::max())) {
                return nullptr;
            }
            pid = static_cast<pid_t>(parsed);
        }
        return POLKIT_SUBJECT(polkit_unix_process_new_for_owner(pid, getuid(), 0));
    }

    return nullptr;
}

Result<bool> PolkitAuthority::checkAuthorization(const std::string& actionId,
                                                  const std::string& subjectType,
                                                  const std::string& subjectId,
                                                  bool allowUserInteraction) {
    if (!impl_->polkitAuthority) {
        return Result<bool>(SmithError(ErrorCategory::Permission, 0,
            "polkit authority not initialized"));
    }
    if (actionId.empty()) {
        return Result<bool>(SmithError(ErrorCategory::InvalidArgument, 0,
            "polkit action ID must not be empty"));
    }

    PolkitSubject* subject = createSubject(subjectType, subjectId);
    if (!subject) {
        return Result<bool>(SmithError(ErrorCategory::InvalidArgument, 0,
            "invalid or unsupported polkit subject: " + subjectType));
    }

    GError* error = nullptr;
    PolkitAuthorizationResult* result = polkit_authority_check_authorization_sync(
        impl_->polkitAuthority,
        subject,
        actionId.c_str(),
        nullptr,
        allowUserInteraction ? POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION
                             : POLKIT_CHECK_AUTHORIZATION_FLAGS_NONE,
        impl_->cancellable,
        &error
    );

    g_object_unref(subject);

    if (error) {
        const std::string message = error->message ? error->message : "unknown polkit error";
        const int errorCode = error->code;
        g_error_free(error);
        return Result<bool>(SmithError(ErrorCategory::Permission, errorCode, message));
    }

    if (!result) {
        return Result<bool>(SmithError(ErrorCategory::Permission, 0,
            "polkit authorization check returned null"));
    }

    const bool authorized = polkit_authorization_result_get_is_authorized(result);
    const bool challenge = polkit_authorization_result_get_is_challenge(result);
    g_object_unref(result);

    if (challenge && !authorized) {
        return Result<bool>(SmithError(ErrorCategory::Permission, 0,
            "authorization requires user interaction"));
    }

    return Result<bool>(authorized);
}

Result<std::string> PolkitAuthority::obtainAuthorization(const std::string& actionId,
                                                          const std::string& subjectType,
                                                          const std::string& subjectId,
                                                          const std::string& message,
                                                          const std::string& details) {
    if (!impl_->polkitAuthority) {
        return Result<std::string>(SmithError(ErrorCategory::Permission, 0,
            "polkit authority not initialized"));
    }
    if (actionId.empty()) {
        return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
            "polkit action ID must not be empty"));
    }

    PolkitSubject* subject = createSubject(subjectType, subjectId);
    if (!subject) {
        return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
            "invalid or unsupported polkit subject: " + subjectType));
    }

    PolkitDetails* polkitDetails = polkit_details_new();
    if (!polkitDetails) {
        g_object_unref(subject);
        return Result<std::string>(SmithError(ErrorCategory::Permission, 0,
            "failed to allocate polkit details"));
    }
    if (!message.empty()) {
        polkit_details_insert(polkitDetails, "polkit.message", message.c_str());
    }
    if (!details.empty()) {
        polkit_details_insert(polkitDetails, "details", details.c_str());
    }

    GError* error = nullptr;
    PolkitAuthorizationResult* result = polkit_authority_check_authorization_sync(
        impl_->polkitAuthority,
        subject,
        actionId.c_str(),
        polkitDetails,
        POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION,
        impl_->cancellable,
        &error
    );

    g_object_unref(subject);
    g_object_unref(polkitDetails);

    if (error) {
        const std::string errorMessage = error->message ? error->message : "unknown polkit error";
        const int errorCode = error->code;
        g_error_free(error);
        return Result<std::string>(SmithError(ErrorCategory::Permission, errorCode, errorMessage));
    }

    if (!result) {
        return Result<std::string>(SmithError(ErrorCategory::Permission, 0,
            "polkit authorization returned null"));
    }

    const bool authorized = polkit_authorization_result_get_is_authorized(result);
    const gchar* temporaryId =
        polkit_authorization_result_get_temporary_authorization_id(result);
    const std::string temporaryAuthorizationId = temporaryId ? temporaryId : "";
    g_object_unref(result);

    if (!authorized) {
        return Result<std::string>(SmithError(ErrorCategory::Permission, 0,
            "authorization denied"));
    }

    return Result<std::string>(temporaryAuthorizationId);
}

}
