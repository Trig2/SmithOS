#include "smithos/ipc/dbus.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"

#include <dbus/dbus.h>
#include <iostream>
#include <unordered_map>
#include <mutex>
#include <algorithm>

namespace smithos::ipc {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;

DBusHandlerResult handleMessage(DBusConnection* conn, DBusMessage* msg, void* userData) {
    const char* path = dbus_message_get_path(msg);
    const char* interface = dbus_message_get_interface(msg);
    const char* member = dbus_message_get_member(msg);

    if (!path || !interface || !member) {
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    }

    DbusConnection* self = static_cast<DbusConnection*>(userData);
    if (!self) {
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    }

    DBusMethodInfo selectedMethod;
    {
        std::lock_guard<std::mutex> lock(self->registryMutex_);
        auto it = self->objectRegistry_.find(path);
        if (it == self->objectRegistry_.end() || it->second.interface != interface) {
            return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
        }

        auto methodIt = std::find_if(it->second.methods.begin(), it->second.methods.end(),
            [member](const DBusMethodInfo& method) { return method.name == member; });
        if (methodIt == it->second.methods.end()) {
            return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
        }
        selectedMethod = *methodIt;
    }

    {
        const auto& method = selectedMethod;
            DBusMessageIter iter;
            dbus_message_iter_init(msg, &iter);

            std::vector<std::string> args;
            int type;
            while ((type = dbus_message_iter_get_arg_type(&iter)) != DBUS_TYPE_INVALID) {
                if (type == DBUS_TYPE_STRING) {
                    const char* str;
                    dbus_message_iter_get_basic(&iter, &str);
                    args.push_back(str ? str : "");
                }
                dbus_message_iter_next(&iter);
            }

            auto result = method.handler(args);

            DBusMessage* reply;
            if (result.ok()) {
                reply = dbus_message_new_method_return(msg);
                if (reply) {
                    DBusMessageIter replyIter;
                    dbus_message_iter_init_append(reply, &replyIter);
                    for (const auto& arg : result.value()) {
                        dbus_message_iter_append_basic(&replyIter, DBUS_TYPE_STRING, &arg);
                    }
                }
            } else {
                reply = dbus_message_new_error(msg, "org.smithos.Error", result.error().message().c_str());
            }

            if (reply) {
                dbus_connection_send(conn, reply, nullptr);
                dbus_message_unref(reply);
            }
            return DBUS_HANDLER_RESULT_HANDLED;
        }
    }

    return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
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

DbusConnection::~DbusConnection() {
    disconnect();
}

Result<void> DbusConnection::connect(bool systemBus) {
    if (connection_) {
        return Result<void>(SmithError::Ok());
    }

    DBusError error;
    dbus_error_init(&error);

    DBusConnection* conn = systemBus
        ? dbus_bus_get(DBUS_BUS_SYSTEM, &error)
        : dbus_bus_get(DBUS_BUS_SESSION, &error);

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
        dbus_error_free(&error);
        return Result<void>(SmithError(ErrorCategory::Ipc, ret,
            "failed to request dbus name: " + name));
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
        dbus_message_iter_append_basic(&iter, DBUS_TYPE_STRING, &arg);
    }

    DBusError error;
    dbus_error_init(&error);

    DBusPendingCall* pending;
    if (!dbus_connection_send_with_reply(static_cast<DBusConnection*>(connection_.get()),
                                          msg, &pending, -1)) {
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
            const char* str;
            dbus_message_iter_get_basic(&replyIter, &str);
            reply.push_back(str ? str : "");
        }
        dbus_message_iter_next(&replyIter);
    }

    dbus_message_unref(replyMsg);
    return Result<void>(SmithError::Ok());
}

void DbusConnection::processEvents(int timeoutMs) {
    if (!connection_) return;
    DBusConnection* conn = static_cast<DBusConnection*>(connection_.get());
    dbus_connection_read_write_dispatch(conn, timeoutMs);
}

}
