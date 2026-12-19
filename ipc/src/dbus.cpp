#include "smithos/ipc/dbus.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <dbus/dbus.h>
#include <iostream>
#include <unordered_map>
#include <mutex>
#include <algorithm>
#include <type_traits>
#include <bit>
#include <string>
#include <charconv>
#include <limits>
#include <cstdlib>
#include <cerrno>
#include <fstream>
#include <sstream>
#include <unistd.h>

namespace smithos::ipc {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

namespace {
std::string encodeLengthPrefixed(const std::string& value) {
    return std::to_string(value.size()) + ":" + value;
}

std::string canonicalValue(const DBusValue& value) {
    return std::visit([](const auto& item) -> std::string {
        using T = std::decay_t<decltype(item)>;
        if constexpr (std::is_same_v<T, std::string>) {
            return "s:" + encodeLengthPrefixed(item);
        } else if constexpr (std::is_same_v<T, bool>) {
            return item ? "b:1" : "b:0";
        } else if constexpr (std::is_same_v<T, int32_t>) {
            return "i32:" + std::to_string(item);
        } else if constexpr (std::is_same_v<T, uint32_t>) {
            return "u32:" + std::to_string(item);
        } else if constexpr (std::is_same_v<T, int64_t>) {
            return "i64:" + std::to_string(item);
        } else if constexpr (std::is_same_v<T, uint64_t>) {
            return "u64:" + std::to_string(item);
        } else if constexpr (std::is_same_v<T, double>) {
            // Encode the IEEE-754 bits so -0, +0, infinities and NaN payloads
            // cannot collapse into the same textual representation.
            const uint64_t bits = std::bit_cast<uint64_t>(item);
            static constexpr char hex[] = "0123456789abcdef";
            std::string encoded(16, '0');
            for (int index = 15; index >= 0; --index) {
                encoded[static_cast<std::size_t>(index)] = hex[(bits >> ((15 - index) * 4)) & 0x0f];
            }
            return "f64:" + encoded;
        } else {
            std::string encoded = "as:" + std::to_string(item.size()) + ":";
            for (const auto& element : item) {
                encoded += encodeLengthPrefixed(element);
            }
            return encoded;
        }
    }, value);
}
} // namespace

Result<std::string> DBusCallContext::verifiedPrincipal() const {
    if (sender.empty() || sender.front() != ':' ||
        !dbus_validate_bus_name(sender.c_str(), nullptr) ||
        !hasUnixUser || !hasUnixProcess || processId == 0) {
        return SmithError(ErrorCategory::Permission, 0,
            "verified D-Bus principal requires a unique sender name, daemon-verified UID, and nonzero PID");
    }
    return std::string("dbus-sender:") + sender +
        "|unix-process:" + std::to_string(processId) +
        "|unix-user:" + std::to_string(userId);
}

Result<uint64_t> getProcessStartTimeTicks(pid_t processId, uid_t expectedUid) {
    if (processId <= 0) {
        return SmithError(ErrorCategory::InvalidArgument, 0,
            "process start-time lookup requires a positive PID");
    }
    if (expectedUid == static_cast<uid_t>(-1)) {
        return SmithError(ErrorCategory::InvalidArgument, 0,
            "process identity lookup requires an expected UID");
    }
    const std::string procRoot = "/proc/" + std::to_string(processId);
    std::ifstream status(procRoot + "/status");
    if (!status) {
        return SmithError(ErrorCategory::Permission, errno,
            "cannot inspect the original requester credentials");
    }
    std::string statusLine;
    bool uidMatched = false;
    while (std::getline(status, statusLine)) {
        if (statusLine.rfind("Uid:", 0) != 0) continue;
        std::istringstream uidFields(statusLine.substr(4));
        uid_t realUid = static_cast<uid_t>(-1);
        uid_t effectiveUid = static_cast<uid_t>(-1);
        if (uidFields >> realUid >> effectiveUid)
            uidMatched = realUid == expectedUid && effectiveUid == expectedUid;
        break;
    }
    if (!uidMatched) {
        return SmithError(ErrorCategory::Permission, 0,
            "requester PID no longer belongs to the authenticated D-Bus UID");
    }

    std::ifstream input(procRoot + "/stat");
    if (!input) {
        return SmithError(ErrorCategory::Permission, errno,
            "cannot inspect the original requester process");
    }
    std::string statLine;
    std::getline(input, statLine);
    const auto commandEnd = statLine.rfind(')');
    if (commandEnd == std::string::npos || commandEnd + 2 >= statLine.size()) {
        return SmithError(ErrorCategory::Service, 0,
            "kernel process stat record is malformed");
    }
    std::istringstream fields(statLine.substr(commandEnd + 2));
    std::string field;
    // The first token is field 3 (state); starttime is field 22.
    for (int index = 0; index <= 19; ++index) {
        if (!(fields >> field)) {
            return SmithError(ErrorCategory::Service, 0,
                "kernel process stat record is incomplete");
        }
    }
    uint64_t startTime = 0;
    const auto parsed = std::from_chars(field.data(), field.data() + field.size(), startTime);
    if (parsed.ec != std::errc{} || parsed.ptr != field.data() + field.size() ||
        startTime == 0) {
        return SmithError(ErrorCategory::Service, 0,
            "kernel process start time is invalid");
    }
    return startTime;
}

std::map<std::string, std::string> canonicalizeArguments(
    const std::vector<DBusValue>& arguments) {
    std::map<std::string, std::string> canonical;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        canonical.emplace("arg" + std::to_string(index), canonicalValue(arguments[index]));
    }
    return canonical;
}


static bool decodeValues(DBusMessage* msg, std::vector<DBusValue>& values) {
    DBusMessageIter it;
    if (!dbus_message_iter_init(msg, &it)) return true;
    do {
        const int type = dbus_message_iter_get_arg_type(&it);
        switch (type) {
        case DBUS_TYPE_STRING: {
            const char* v = nullptr; dbus_message_iter_get_basic(&it, &v);
            values.emplace_back(std::string(v ? v : "")); break;
        }
        case DBUS_TYPE_BOOLEAN: {
            dbus_bool_t v = FALSE; dbus_message_iter_get_basic(&it, &v);
            values.emplace_back(v != FALSE); break;
        }
        case DBUS_TYPE_INT32: { dbus_int32_t v{}; dbus_message_iter_get_basic(&it, &v); values.emplace_back(static_cast<int32_t>(v)); break; }
        case DBUS_TYPE_UINT32: { dbus_uint32_t v{}; dbus_message_iter_get_basic(&it, &v); values.emplace_back(static_cast<uint32_t>(v)); break; }
        case DBUS_TYPE_INT64: { dbus_int64_t v{}; dbus_message_iter_get_basic(&it, &v); values.emplace_back(static_cast<int64_t>(v)); break; }
        case DBUS_TYPE_UINT64: { dbus_uint64_t v{}; dbus_message_iter_get_basic(&it, &v); values.emplace_back(static_cast<uint64_t>(v)); break; }
        case DBUS_TYPE_DOUBLE: { double v{}; dbus_message_iter_get_basic(&it, &v); values.emplace_back(v); break; }
        case DBUS_TYPE_ARRAY: {
            DBusMessageIter sub; dbus_message_iter_recurse(&it, &sub);
            if (dbus_message_iter_get_element_type(&it) != DBUS_TYPE_STRING) return false;
            std::vector<std::string> items;
            while (dbus_message_iter_get_arg_type(&sub) != DBUS_TYPE_INVALID) {
                const char* v = nullptr; dbus_message_iter_get_basic(&sub, &v);
                items.emplace_back(v ? v : ""); dbus_message_iter_next(&sub);
            }
            values.emplace_back(std::move(items)); break;
        }
        default: return false;
        }
    } while (dbus_message_iter_next(&it));
    return true;
}

static bool appendValue(DBusMessageIter* it, const DBusValue& value) {
    return std::visit([it](const auto& v) -> bool {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::string>) {
            const char* p = v.c_str(); return dbus_message_iter_append_basic(it, DBUS_TYPE_STRING, &p);
        } else if constexpr (std::is_same_v<T, bool>) {
            dbus_bool_t p = v ? TRUE : FALSE; return dbus_message_iter_append_basic(it, DBUS_TYPE_BOOLEAN, &p);
        } else if constexpr (std::is_same_v<T, int32_t>) {
            dbus_int32_t p = v; return dbus_message_iter_append_basic(it, DBUS_TYPE_INT32, &p);
        } else if constexpr (std::is_same_v<T, uint32_t>) {
            dbus_uint32_t p = v; return dbus_message_iter_append_basic(it, DBUS_TYPE_UINT32, &p);
        } else if constexpr (std::is_same_v<T, int64_t>) {
            dbus_int64_t p = v; return dbus_message_iter_append_basic(it, DBUS_TYPE_INT64, &p);
        } else if constexpr (std::is_same_v<T, uint64_t>) {
            dbus_uint64_t p = v; return dbus_message_iter_append_basic(it, DBUS_TYPE_UINT64, &p);
        } else if constexpr (std::is_same_v<T, double>) {
            double p = v; return dbus_message_iter_append_basic(it, DBUS_TYPE_DOUBLE, &p);
        } else {
            DBusMessageIter sub;
            if (!dbus_message_iter_open_container(it, DBUS_TYPE_ARRAY, DBUS_TYPE_STRING_AS_STRING, &sub)) return false;
            for (const auto& item : v) {
                const char* p = item.c_str();
                if (!dbus_message_iter_append_basic(&sub, DBUS_TYPE_STRING, &p)) return false;
            }
            return dbus_message_iter_close_container(it, &sub);
        }
    }, value);
}

static std::string valueSignature(const DBusValue& value) {
    return std::visit([](const auto& v) -> std::string {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::string>) return "s";
        else if constexpr (std::is_same_v<T, bool>) return "b";
        else if constexpr (std::is_same_v<T, int32_t>) return "i";
        else if constexpr (std::is_same_v<T, uint32_t>) return "u";
        else if constexpr (std::is_same_v<T, int64_t>) return "x";
        else if constexpr (std::is_same_v<T, uint64_t>) return "t";
        else if constexpr (std::is_same_v<T, double>) return "d";
        else return "as";
    }, value);
}

static std::string valuesSignature(const std::vector<DBusValue>& values) {
    std::string result;
    for (const auto& value : values) result += valueSignature(value);
    return result;
}

static std::string legacyString(const DBusValue& value) {
    return std::visit([](const auto& v) -> std::string {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::string>) return v;
        else if constexpr (std::is_same_v<T, bool>) return v ? "true" : "false";
        else if constexpr (std::is_same_v<T, std::vector<std::string>>) return {};
        else return std::to_string(v);
    }, value);
}

static bool resolveUnixProcessId(DBusConnection* connection, const char* sender,
                                 uint32_t& processId) {
    if (!connection || !sender || !*sender) return false;

    DBusMessage* request = dbus_message_new_method_call(
        DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS,
        "GetConnectionUnixProcessID");
    if (!request) return false;

    DBusMessageIter args;
    dbus_message_iter_init_append(request, &args);
    const char* destination = sender;
    if (!dbus_message_iter_append_basic(&args, DBUS_TYPE_STRING, &destination)) {
        dbus_message_unref(request);
        return false;
    }

    DBusError error;
    dbus_error_init(&error);
    DBusMessage* response = dbus_connection_send_with_reply_and_block(
        connection, request, 5000, &error);
    dbus_message_unref(request);

    bool resolved = false;
    if (response && !dbus_error_is_set(&error)) {
        DBusMessageIter result;
        if (dbus_message_iter_init(response, &result) &&
            dbus_message_iter_get_arg_type(&result) == DBUS_TYPE_UINT32) {
            dbus_uint32_t pid = 0;
            dbus_message_iter_get_basic(&result, &pid);
            processId = static_cast<uint32_t>(pid);
            resolved = true;
        }
    }

    if (response) dbus_message_unref(response);
    if (dbus_error_is_set(&error)) dbus_error_free(&error);
    return resolved;
}

static bool legacyValues(const std::vector<std::string>& strings, const std::string& signature,
                        std::vector<DBusValue>& values) {
    if (!dbus_signature_validate(signature.c_str(), nullptr)) return false;
    if (signature == "as") {
        values.emplace_back(strings);
        return true;
    }
    DBusSignatureIter it; dbus_signature_iter_init(&it, signature.c_str());
    size_t index = 0;
    while (dbus_signature_iter_get_current_type(&it) != DBUS_TYPE_INVALID) {
        if (index >= strings.size()) return false;
        const char* sig = dbus_signature_iter_get_signature(&it);
        const char code = sig && *sig ? *sig : '\0';
        std::string s = strings[index++];
        try {
            switch (code) {
            case DBUS_TYPE_STRING: values.emplace_back(std::move(s)); break;
            case DBUS_TYPE_BOOLEAN:
                if (s != "true" && s != "false" && s != "1" && s != "0") return false;
                values.emplace_back(s == "true" || s == "1"); break;
            case DBUS_TYPE_INT32: {
                int32_t value{};
                auto parsed = std::from_chars(s.data(), s.data() + s.size(), value);
                if (parsed.ec != std::errc{} || parsed.ptr != s.data() + s.size()) return false;
                values.emplace_back(value); break;
            }
            case DBUS_TYPE_UINT32: {
                uint32_t value{};
                auto parsed = std::from_chars(s.data(), s.data() + s.size(), value);
                if (parsed.ec != std::errc{} || parsed.ptr != s.data() + s.size()) return false;
                values.emplace_back(value); break;
            }
            case DBUS_TYPE_INT64: {
                int64_t value{};
                auto parsed = std::from_chars(s.data(), s.data() + s.size(), value);
                if (parsed.ec != std::errc{} || parsed.ptr != s.data() + s.size()) return false;
                values.emplace_back(value); break;
            }
            case DBUS_TYPE_UINT64: {
                uint64_t value{};
                auto parsed = std::from_chars(s.data(), s.data() + s.size(), value);
                if (parsed.ec != std::errc{} || parsed.ptr != s.data() + s.size()) return false;
                values.emplace_back(value); break;
            }
            case DBUS_TYPE_DOUBLE: {
                errno = 0;
                char* end = nullptr;
                const double value = std::strtod(s.c_str(), &end);
                if (errno == ERANGE || end != s.c_str() + s.size() || end == s.c_str()) return false;
                values.emplace_back(value); break;
            }
            case DBUS_TYPE_ARRAY:
                if (std::string(sig) != "as") return false;
                values.emplace_back(std::vector<std::string>{}); break;
            default: return false;
            }
        } catch (...) { return false; }
        dbus_free(const_cast<char*>(sig));
        if (!dbus_signature_iter_next(&it)) break;
    }
    return index == strings.size();
}


DBusHandlerResult handleMessage(DBusConnection* conn, DBusMessage* msg, void* userData) {
    const char* path = dbus_message_get_path(msg);
    const char* interface = dbus_message_get_interface(msg);
    const char* member = dbus_message_get_member(msg);
    if (!path || !interface || !member) return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    auto* self = static_cast<DbusConnection*>(userData);
    if (!self) return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;

    DBusMethodInfo method;
    DbusConnection::AuthorizationHandler authorizationHandler;
    {
        std::lock_guard<std::mutex> lock(self->registryMutex_);
        auto object = self->objectRegistry_.find(path);
        if (object == self->objectRegistry_.end() || object->second.interface != interface)
            return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
        auto found = std::find_if(object->second.methods.begin(), object->second.methods.end(),
            [member](const DBusMethodInfo& item) { return item.name == member; });
        if (found == object->second.methods.end()) return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
        method = *found;
        authorizationHandler = self->authorizationHandler_;
    }

    DBusMessage* reply = nullptr;
    std::vector<DBusValue> decoded;
    const char* actualSignature = dbus_message_get_signature(msg);
    const std::string expected = method.inArgs;
    if (!actualSignature || expected != actualSignature || !decodeValues(msg, decoded)) {
        reply = dbus_message_new_error(msg, "org.smithos.Error.InvalidArgs",
                                       "D-Bus input signature or argument types do not match method declaration");
    } else {
        DBusCallContext callContext;
        bool contextResolved = true;
        if (method.contextHandler || authorizationHandler) {
            const char* sender = dbus_message_get_sender(msg);
            if (!sender || !*sender) {
                contextResolved = false;
            } else {
                callContext.sender = sender;
                DBusError identityError;
                dbus_error_init(&identityError);
                const unsigned long uid = dbus_bus_get_unix_user(conn, sender, &identityError);
                if (dbus_error_is_set(&identityError) || uid > UINT32_MAX) {
                    contextResolved = false;
                    if (dbus_error_is_set(&identityError)) dbus_error_free(&identityError);
                } else {
                    callContext.userId = static_cast<uint32_t>(uid);
                    callContext.hasUnixUser = true;
                }

                if (contextResolved) {
                    callContext.hasUnixProcess = resolveUnixProcessId(
                        conn, sender, callContext.processId);
                    // UID-only identity is insufficient for session routing or
                    // process-bound authorization. Fail closed if the bus daemon
                    // cannot provide the sender PID.
                    if (!callContext.hasUnixProcess || callContext.processId == 0) {
                        contextResolved = false;
                    }
                    if (contextResolved) {
                        // Bind this dispatch to the kernel process incarnation while
                        // the D-Bus sender identity is being resolved. A PID alone is
                        // insufficient because it may be recycled before an approved
                        // operation is eventually executed.
                        auto startTime = getProcessStartTimeTicks(
                            static_cast<pid_t>(callContext.processId),
                            static_cast<uid_t>(callContext.userId));
                        if (!startTime.ok()) {
                            contextResolved = false;
                        } else {
                            callContext.processStartTimeTicks = startTime.value();
                        }
                    }
                }
            }
        }

        if (!contextResolved) {
            reply = dbus_message_new_error(msg, "org.smithos.Error.IdentityUnavailable",
                                           "D-Bus daemon could not authenticate the caller identity");
        } else if (authorizationHandler) {
            auto authorization = authorizationHandler(callContext, interface, member, decoded);
            if (!authorization.ok()) {
                reply = dbus_message_new_error(msg, "org.smithos.Error.AccessDenied",
                                               authorization.error().message().c_str());
            }
        }
        if (!reply) {
        std::vector<DBusValue> output;
        bool ok = false;
        if (method.contextHandler) {
            auto result = method.contextHandler(callContext, decoded);
            if (result.ok()) { output = std::move(result.value()); ok = true; }
            else reply = dbus_message_new_error(msg, "org.smithos.Error", result.error().message().c_str());
        } else if (method.typedHandler) {
            auto result = method.typedHandler(decoded);
            if (result.ok()) { output = std::move(result.value()); ok = true; }
            else reply = dbus_message_new_error(msg, "org.smithos.Error", result.error().message().c_str());
        } else if (method.handler) {
            std::vector<std::string> legacyArgs;
            for (const auto& value : decoded) legacyArgs.push_back(legacyString(value));
            auto result = method.handler(legacyArgs);
            if (result.ok()) ok = legacyValues(result.value(), method.outArgs, output);
            else reply = dbus_message_new_error(msg, "org.smithos.Error", result.error().message().c_str());
            if (result.ok() && !ok)
                reply = dbus_message_new_error(msg, "org.smithos.Error.InvalidReturn",
                                               "legacy handler result does not match declared output signature");
        }
        if (ok) {
            if (valuesSignature(output) != method.outArgs) {
                reply = dbus_message_new_error(msg, "org.smithos.Error.InvalidReturn",
                                               "handler output does not match declared D-Bus signature");
            } else {
                reply = dbus_message_new_method_return(msg);
                if (reply) {
                    DBusMessageIter out; dbus_message_iter_init_append(reply, &out);
                    for (const auto& value : output) {
                        if (!appendValue(&out, value)) {
                            dbus_message_unref(reply);
                            reply = dbus_message_new_error(msg, "org.smithos.Error.NoMemory",
                                                           "failed to encode D-Bus method reply");
                            break;
                        }
                    }
                }
            }
        }
        }
    }
    if (reply) { dbus_connection_send(conn, reply, nullptr); dbus_message_unref(reply); }
    return DBUS_HANDLER_RESULT_HANDLED;
}
static void unregisterHandler(DBusConnection* conn, void* userData) {
    (void)conn;
    (void)userData;
}

static const DBusObjectPathVTable g_vtable = {
    unregisterHandler,
    handleMessage,
    nullptr,
    nullptr,
    nullptr,
    nullptr
};

DbusConnection::DbusConnection() = default;

void DbusConnection::setAuthorizationHandler(AuthorizationHandler handler) {
    authorizationHandler_ = std::move(handler);
}

DbusConnection::~DbusConnection() {
    disconnect();
}

Result<void> DbusConnection::connect(bool systemBus) {
    static std::once_flag dbusThreadInitialization;
    static bool dbusThreadingReady = false;
    std::call_once(dbusThreadInitialization, [] {
        dbusThreadingReady = dbus_threads_init_default() != FALSE;
    });
    if (!dbusThreadingReady) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "could not initialize thread-safe D-Bus support"));
    }
    if (connection_) {
        return Result<void>(SmithError::Ok());
    }

    DBusError error;
    dbus_error_init(&error);

    // Each DbusConnection owns an independent connection. dbus_bus_get()
    // returns a process-wide shared connection, which breaks isolation when
    // client and service objects coexist in the same process.
    DBusConnection* conn = systemBus
        ? dbus_bus_get_private(DBUS_BUS_SYSTEM, &error)
        : dbus_bus_get_private(DBUS_BUS_SESSION, &error);

    if (dbus_error_is_set(&error)) {
        dbus_error_free(&error);
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to connect to dbus bus"));
    }
    if (!conn) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "dbus connection is null"));
    }

    connection_.reset(conn);
    systemBus_ = systemBus;

    dbus_connection_set_exit_on_disconnect(conn, FALSE);
    return Result<void>(SmithError::Ok());
}

void DbusConnection::disconnect() {
    if (connection_) {
        DBusConnection* conn = static_cast<DBusConnection*>(connection_.get());

        std::lock_guard<std::mutex> lock(registryMutex_);
        for (const auto& [path, _] : objectRegistry_) {
            dbus_connection_unregister_object_path(conn, path.c_str());
        }
        objectRegistry_.clear();

        connection_.reset(nullptr);
        systemBus_ = false;
    }
}

Result<void> DbusConnection::requestName(const std::string& name) {
    if (!connection_) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "dbus connection is not open"));
    }

    DBusError error;
    dbus_error_init(&error);
    int ret = dbus_bus_request_name(
        static_cast<DBusConnection*>(connection_.get()), name.c_str(),
        DBUS_NAME_FLAG_REPLACE_EXISTING, &error);
    if (dbus_error_is_set(&error)) {
        const std::string errorName = error.name ? error.name : "unknown D-Bus error";
        const std::string errorMessage = error.message ? error.message : "no error detail";
        dbus_error_free(&error);
        return Result<void>(SmithError(ErrorCategory::Ipc, ret,
            "failed to request D-Bus name '" + name + "' (" + errorName +
            "): " + errorMessage));
    }
    if (ret != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        return Result<void>(SmithError(ErrorCategory::Ipc, ret,
            "not primary owner of dbus name: " + name));
    }
    return Result<void>(SmithError::Ok());
}

Result<void> DbusConnection::registerObject(const std::string& path,
                                            const std::string& interface,
                                            const std::vector<DBusMethodInfo>& methods,
                                            const std::vector<DBusSignalInfo>& signals) {
    if (!connection_) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "dbus connection is not open"));
    }

    DBusConnection* conn = static_cast<DBusConnection*>(connection_.get());

    if (!dbus_validate_path(path.c_str(), nullptr) ||
        !dbus_validate_interface(interface.c_str(), nullptr)) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "invalid D-Bus object path or interface name"));
    }

    for (const auto& method : methods) {
        if (!dbus_validate_member(method.name.c_str(), nullptr) ||
            !dbus_signature_validate(method.inArgs.c_str(), nullptr) ||
            !dbus_signature_validate(method.outArgs.c_str(), nullptr) ||
            (!method.handler && !method.typedHandler && !method.contextHandler)) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid D-Bus method name/signature or missing handler: " + method.name));
        }
    }

    for (const auto& signal : signals) {
        if (!dbus_validate_member(signal.name.c_str(), nullptr) ||
            !dbus_signature_validate(signal.args.c_str(), nullptr)) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid D-Bus signal name or signature: " + signal.name));
        }
    }

    std::lock_guard<std::mutex> lock(registryMutex_);
    if (objectRegistry_.find(path) != objectRegistry_.end()) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "object already registered at path: " + path));
    }

    if (!dbus_connection_register_object_path(conn, path.c_str(), &g_vtable, this)) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to register object path: " + path));
    }

    objectRegistry_[path] = ObjectVTable{interface, methods, signals};
    return Result<void>(SmithError::Ok());
}

Result<void> DbusConnection::unregisterObject(const std::string& path) {
    if (!connection_) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "dbus connection is not open"));
    }

    DBusConnection* conn = static_cast<DBusConnection*>(connection_.get());

    std::lock_guard<std::mutex> lock(registryMutex_);
    auto it = objectRegistry_.find(path);
    if (it == objectRegistry_.end()) {
        return Result<void>(SmithError(ErrorCategory::NotFound, 0,
            "object not registered at path: " + path));
    }

    dbus_connection_unregister_object_path(conn, path.c_str());
    objectRegistry_.erase(it);
    return Result<void>(SmithError::Ok());
}

Result<void> DbusConnection::emitSignal(const std::string& interface,
                                        const std::string& member,
                                        const std::string& path) {
    return emitSignal(interface, member, path, {});
}

Result<void> DbusConnection::emitSignal(const std::string& interface,
                                        const std::string& member,
                                        const std::string& path,
                                        const std::vector<DBusValue>& args) {
    if (!dbus_validate_path(path.c_str(), nullptr) ||
        !dbus_validate_interface(interface.c_str(), nullptr) ||
        !dbus_validate_member(member.c_str(), nullptr)) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "invalid D-Bus signal path, interface, or member"));
    }

    std::string expectedSignature;
    {
        std::lock_guard<std::mutex> lock(registryMutex_);
        const auto object = objectRegistry_.find(path);
        if (object == objectRegistry_.end() || object->second.interface != interface) {
            return Result<void>(SmithError(ErrorCategory::NotFound, 0,
                "signal object or interface is not registered"));
        }
        const auto signal = std::find_if(object->second.signals.begin(),
                                         object->second.signals.end(),
            [&member](const DBusSignalInfo& item) { return item.name == member; });
        if (signal == object->second.signals.end()) {
            return Result<void>(SmithError(ErrorCategory::NotFound, 0,
                "signal is not registered: " + member));
        }
        expectedSignature = signal->args;
    }

    if (!connection_) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "dbus connection is not open"));
    }

    DBusMessage* msg = dbus_message_new_signal(path.c_str(), interface.c_str(),
                                               member.c_str());
    if (!msg) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to allocate dbus signal message"));
    }
    DBusMessageIter iter;
    dbus_message_iter_init_append(msg, &iter);
    for (const auto& value : args) {
        if (!appendValue(&iter, value)) {
            dbus_message_unref(msg);
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "failed to encode D-Bus signal arguments"));
        }
    }
    const char* actualSignature = dbus_message_get_signature(msg);
    if (!actualSignature || expectedSignature != actualSignature) {
        dbus_message_unref(msg);
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "D-Bus signal arguments do not match the registered signature"));
    }

    dbus_bool_t sent = dbus_connection_send(
        static_cast<DBusConnection*>(connection_.get()), msg, nullptr);
    dbus_connection_flush(static_cast<DBusConnection*>(connection_.get()));
    dbus_message_unref(msg);

    if (!sent) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to send dbus signal"));
    }
    return Result<void>(SmithError::Ok());
}

Result<void> DbusConnection::emitSignalTo(
    const std::string& destination, const std::string& interface,
    const std::string& member, const std::string& path,
    const std::vector<DBusValue>& args) {
    if (destination.empty() || destination.front() != ':' ||
        !dbus_validate_bus_name(destination.c_str(), nullptr) ||
        !dbus_validate_path(path.c_str(), nullptr) ||
        !dbus_validate_interface(interface.c_str(), nullptr) ||
        !dbus_validate_member(member.c_str(), nullptr)) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "destination-scoped signal requires a valid unique bus name and signal identifiers"));
    }

    std::string expectedSignature;
    {
        std::lock_guard<std::mutex> lock(registryMutex_);
        const auto object = objectRegistry_.find(path);
        if (object == objectRegistry_.end() || object->second.interface != interface)
            return Result<void>(SmithError(ErrorCategory::NotFound, 0,
                "signal object or interface is not registered"));
        const auto signal = std::find_if(object->second.signals.begin(),
            object->second.signals.end(),
            [&member](const DBusSignalInfo& item) { return item.name == member; });
        if (signal == object->second.signals.end())
            return Result<void>(SmithError(ErrorCategory::NotFound, 0,
                "signal is not registered: " + member));
        expectedSignature = signal->args;
    }

    if (!connection_)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "dbus connection is not open"));

    DBusMessage* msg = dbus_message_new_signal(path.c_str(), interface.c_str(),
                                                member.c_str());
    if (!msg)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to allocate dbus signal message"));
    if (!dbus_message_set_destination(msg, destination.c_str())) {
        dbus_message_unref(msg);
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to set destination for D-Bus signal"));
    }

    DBusMessageIter iter;
    dbus_message_iter_init_append(msg, &iter);
    for (const auto& value : args) {
        if (!appendValue(&iter, value)) {
            dbus_message_unref(msg);
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "failed to encode D-Bus signal arguments"));
        }
    }
    const char* actualSignature = dbus_message_get_signature(msg);
    if (!actualSignature || expectedSignature != actualSignature) {
        dbus_message_unref(msg);
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "D-Bus signal arguments do not match the registered signature"));
    }

    const dbus_bool_t sent = dbus_connection_send(
        static_cast<DBusConnection*>(connection_.get()), msg, nullptr);
    dbus_connection_flush(static_cast<DBusConnection*>(connection_.get()));
    dbus_message_unref(msg);
    if (!sent)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to send destination-scoped D-Bus signal"));
    return Result<void>(SmithError::Ok());
}

Result<void> DbusConnection::callMethod(const std::string& destination,
                                        const std::string& path,
                                        const std::string& interface,
                                        const std::string& member,
                                        const std::vector<std::string>& args,
                                        std::vector<std::string>& reply) {
    if (!connection_) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "dbus connection is not open"));
    }

    DBusMessage* msg = dbus_message_new_method_call(destination.c_str(),
                                                     path.c_str(),
                                                     interface.c_str(),
                                                     member.c_str());
    if (!msg) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to allocate method call message"));
    }

    DBusMessageIter iter;
    dbus_message_iter_init_append(msg, &iter);
    for (const auto& arg : args) {
        const char* value = arg.c_str();
        if (!dbus_message_iter_append_basic(&iter, DBUS_TYPE_STRING, &value)) {
            dbus_message_unref(msg);
            return Result<void>(SmithError(ErrorCategory::Ipc, 0,
                "failed to encode string method argument"));
        }
    }

    DBusError error;
    dbus_error_init(&error);

    DBusPendingCall* pending = nullptr;
    if (!dbus_connection_send_with_reply(static_cast<DBusConnection*>(connection_.get()),
                                          msg, &pending, 5000)) {
        dbus_message_unref(msg);
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "failed to send method call"));
    }
    dbus_message_unref(msg);

    dbus_pending_call_block(pending);
    DBusMessage* replyMsg = dbus_pending_call_steal_reply(pending);
    dbus_pending_call_unref(pending);

    if (!replyMsg) {
        return Result<void>(SmithError(ErrorCategory::Ipc, 0,
            "no reply received"));
    }

    if (dbus_message_get_type(replyMsg) == DBUS_MESSAGE_TYPE_ERROR) {
        const char* errName = dbus_message_get_error_name(replyMsg);
        const char* errMsg = nullptr;
        dbus_message_get_args(replyMsg, &error, DBUS_TYPE_STRING, &errMsg, DBUS_TYPE_INVALID);
        std::string msg = errName ? errName : "unknown error";
        if (errMsg) msg += ": " + std::string(errMsg);
        dbus_message_unref(replyMsg);
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, msg));
    }

    DBusMessageIter replyIter;
    dbus_message_iter_init(replyMsg, &replyIter);
    int type;
    while ((type = dbus_message_iter_get_arg_type(&replyIter)) != DBUS_TYPE_INVALID) {
        if (type == DBUS_TYPE_STRING) {
            const char* str = nullptr;
            dbus_message_iter_get_basic(&replyIter, &str);
            reply.push_back(str ? str : "");
        } else if (type == DBUS_TYPE_ARRAY &&
                   dbus_message_iter_get_element_type(&replyIter) == DBUS_TYPE_STRING) {
            DBusMessageIter arrayIter;
            dbus_message_iter_recurse(&replyIter, &arrayIter);
            while (dbus_message_iter_get_arg_type(&arrayIter) != DBUS_TYPE_INVALID) {
                const char* str = nullptr;
                dbus_message_iter_get_basic(&arrayIter, &str);
                reply.push_back(str ? str : "");
                dbus_message_iter_next(&arrayIter);
            }
        } else {
            dbus_message_unref(replyMsg);
            return Result<void>(SmithError(ErrorCategory::Ipc, 0,
                "legacy D-Bus callMethod cannot decode this reply type; use the typed overload"));
        }
        dbus_message_iter_next(&replyIter);
    }

    dbus_message_unref(replyMsg);
    return Result<void>(SmithError::Ok());
}

Result<void> DbusConnection::callMethod(const std::string& destination,
                                        const std::string& path,
                                        const std::string& interface,
                                        const std::string& member,
                                        const std::vector<DBusValue>& args,
                                        std::vector<DBusValue>& reply) {
    if (!connection_)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, "dbus connection is not open"));
    DBusMessage* msg = dbus_message_new_method_call(destination.c_str(), path.c_str(),
                                                     interface.c_str(), member.c_str());
    if (!msg)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, "failed to allocate method call message"));
    DBusMessageIter iter; dbus_message_iter_init_append(msg, &iter);
    for (const auto& value : args) {
        if (!appendValue(&iter, value)) {
            dbus_message_unref(msg);
            return Result<void>(SmithError(ErrorCategory::Ipc, 0, "failed to encode method arguments"));
        }
    }
    DBusPendingCall* pending = nullptr;
    if (!dbus_connection_send_with_reply(static_cast<DBusConnection*>(connection_.get()),
                                          msg, &pending, 5000)) {
        dbus_message_unref(msg);
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, "failed to send method call"));
    }
    dbus_message_unref(msg);
    if (!pending)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, "failed to allocate pending D-Bus call"));
    dbus_pending_call_block(pending);
    DBusMessage* response = dbus_pending_call_steal_reply(pending);
    dbus_pending_call_unref(pending);
    if (!response)
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, "no reply received"));
    if (dbus_message_get_type(response) == DBUS_MESSAGE_TYPE_ERROR) {
        const char* name = dbus_message_get_error_name(response);
        std::string error = name ? name : "unknown D-Bus error";
        DBusMessageIter errorIter;
        if (dbus_message_iter_init(response, &errorIter) &&
            dbus_message_iter_get_arg_type(&errorIter) == DBUS_TYPE_STRING) {
            const char* detail = nullptr; dbus_message_iter_get_basic(&errorIter, &detail);
            if (detail) error += ": " + std::string(detail);
        }
        dbus_message_unref(response);
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, error));
    }
    if (!decodeValues(response, reply)) {
        dbus_message_unref(response);
        return Result<void>(SmithError(ErrorCategory::Ipc, 0, "unsupported type in D-Bus reply"));
    }
    dbus_message_unref(response);
    return Result<void>(SmithError::Ok());
}

void DbusConnection::processEvents(int timeoutMs) {
    if (!connection_) return;
    DBusConnection* conn = static_cast<DBusConnection*>(connection_.get());
    dbus_connection_read_write_dispatch(conn, timeoutMs);
}

}
