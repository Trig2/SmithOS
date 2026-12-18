#include "smithos/security/polkit_authority.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <polkit/polkit.h>
#include <gio/gio.h>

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
        std::string msg = error->message;
        g_error_free(error);
        return Result<void>(SmithError(ErrorCategory::Permission, 0, msg));
    }
    if (!impl_->polkitAuthority) {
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

static PolkitSubject* createSubject(const std::string& subjectType, const std::string& subjectId) {
    if (subjectType == "unix-user") {
        uid_t uid = subjectId.empty() ? getuid() : static_cast<uid_t>(std::stoul(subjectId));
        return POLKIT_SUBJECT(polkit_unix_user_new(uid));
    } else if (subjectType == "unix-process") {
        pid_t pid = subjectId.empty() ? getpid() : static_cast<pid_t>(std::stoul(subjectId));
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

    PolkitSubject* subject = createSubject(subjectType, subjectId);
    if (!subject) {
        return Result<bool>(SmithError(ErrorCategory::InvalidArgument, 0,
            "unsupported subject type: " + subjectType));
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
        std::string msg = error->message;
        g_error_free(error);
        return Result<bool>(SmithError(ErrorCategory::Permission, error->code, msg));
    }

    if (!result) {
        return Result<bool>(SmithError(ErrorCategory::Permission, 0,
            "polkit authorization check returned null"));
    }

    bool authorized = polkit_authorization_result_get_is_authorized(result);
    bool challenge = polkit_authorization_result_get_is_challenge(result);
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

    PolkitSubject* subject = createSubject(subjectType, subjectId);
    if (!subject) {
        return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
            "unsupported subject type: " + subjectType));
    }

    PolkitDetails* polkitDetails = polkit_details_new();
    if (!message.empty()) {
        polkit_details_insert(polkitDetails, "message", message.c_str());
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
        std::string msg = error->message;
        g_error_free(error);
        return Result<std::string>(SmithError(ErrorCategory::Permission, error->code, msg));
    }

    if (!result) {
        return Result<std::string>(SmithError(ErrorCategory::Permission, 0,
            "polkit authorization returned null"));
    }

    bool authorized = polkit_authorization_result_get_is_authorized(result);
    const gchar* tmpAuthId = polkit_authorization_result_get_temporary_authorization_id(result);
    const std::string temporaryAuthorizationId = tmpAuthId ? tmpAuthId : "";
    g_object_unref(result);

    if (!authorized) {
        return Result<std::string>(SmithError(ErrorCategory::Permission, 0,
            "authorization denied"));
    }

    return Result<std::string>(temporaryAuthorizationId);
}

}
