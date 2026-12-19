#pragma once

#include <string>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <variant>
#include <utility>
#include <map>
#include <sys/types.h>

#include <dbus/dbus.h>

#include "smithos/core/error.hpp"

namespace smithos::ipc {

using smithos::core::Result;
using smithos::core::SmithError;

using DBusValue = std::variant<std::string, bool, int32_t, uint32_t, int64_t, uint64_t, double, std::vector<std::string>>;

// Produces a deterministic, type-preserving representation suitable for binding
// an approval to the exact decoded D-Bus argument values. Keys are arg0, arg1, ...
Result<uint64_t> getProcessStartTimeTicks(pid_t processId, uid_t expectedUid);

std::map<std::string, std::string> canonicalizeArguments(
    const std::vector<DBusValue>& arguments);

// Identity supplied by the D-Bus daemon, not by method arguments.
struct DBusCallContext {
    std::string sender;
    uint32_t userId = 0;
    uint32_t processId = 0;
    bool hasUnixUser = false;
    bool hasUnixProcess = false;
    // Captured by the backend when an approval is created; detects PID reuse
    // before a delayed, session-bound operation is executed.
    uint64_t processStartTimeTicks = 0;

    // Returns a stable approval principal only when all identity fields were
    // supplied by the bus daemon. The UID remains the final component so
    // same-user approval checks can compare D-Bus and PolicyKit identities.
    Result<std::string> verifiedPrincipal() const;
};

struct DBusMethodInfo {
    using LegacyHandler =
        std::function<Result<std::vector<std::string>>(const std::vector<std::string>&)>;
    using TypedHandler =
        std::function<Result<std::vector<DBusValue>>(const std::vector<DBusValue>&)>;
    using ContextHandler = std::function<Result<std::vector<DBusValue>>(
        const DBusCallContext&, const std::vector<DBusValue>&)>;

    std::string name;
    std::string inArgs;
    std::string outArgs;
    LegacyHandler handler;
    TypedHandler typedHandler;
    ContextHandler contextHandler;

    DBusMethodInfo() = default;
    DBusMethodInfo(std::string methodName, std::string inputSignature,
                   std::string outputSignature, LegacyHandler legacy = {},
                   TypedHandler typed = {}, ContextHandler contextual = {})
        : name(std::move(methodName)),
          inArgs(std::move(inputSignature)),
          outArgs(std::move(outputSignature)),
          handler(std::move(legacy)),
          typedHandler(std::move(typed)),
          contextHandler(std::move(contextual)) {}
};

struct DBusSignalInfo {
    std::string name;
    std::string args;
};

struct ObjectVTable {
    std::string interface;
    std::vector<DBusMethodInfo> methods;
    std::vector<DBusSignalInfo> signals;
};

class DbusConnection {
public:
    DbusConnection();
    ~DbusConnection();

    DbusConnection(const DbusConnection&) = delete;
    DbusConnection& operator=(const DbusConnection&) = delete;

    using AuthorizationHandler = std::function<Result<void>(const DBusCallContext&, const std::string&, const std::string&, const std::vector<DBusValue>&)>;
    void setAuthorizationHandler(AuthorizationHandler handler);

    Result<void> connect(bool systemBus);
    void disconnect();
    bool isConnected() const { return connection_ != nullptr; }

    Result<void> requestName(const std::string& name);

    Result<void> registerObject(const std::string& path,
                                const std::string& interface,
                                const std::vector<DBusMethodInfo>& methods,
                                const std::vector<DBusSignalInfo>& signals);

    Result<void> unregisterObject(const std::string& path);

    Result<void> emitSignal(const std::string& interface,
                            const std::string& member,
                            const std::string& path);
    Result<void> emitSignal(const std::string& interface,
                            const std::string& member,
                            const std::string& path,
                            const std::vector<DBusValue>& args);
    // Sends a signal only to the authenticated unique bus name supplied by
    // the caller, rather than broadcasting private event data to all clients.
    Result<void> emitSignalTo(const std::string& destination,
                              const std::string& interface,
                              const std::string& member,
                              const std::string& path,
                              const std::vector<DBusValue>& args);

    Result<void> callMethod(const std::string& destination,
                            const std::string& path,
                            const std::string& interface,
                            const std::string& member,
                            const std::vector<std::string>& args,
                            std::vector<std::string>& reply);

    Result<void> callMethod(const std::string& destination,
                            const std::string& path,
                            const std::string& interface,
                            const std::string& member,
                            const std::vector<DBusValue>& args,
                            std::vector<DBusValue>& reply);

    void processEvents(int timeoutMs = 0);

    std::unordered_map<std::string, ObjectVTable>& getObjectRegistry() { return objectRegistry_; }
    std::mutex& getRegistryMutex() { return registryMutex_; }

    friend DBusHandlerResult handleMessage(DBusConnection* conn, DBusMessage* msg, void* userData);

private:
    struct ConnectionDeleter {
        void operator()(void* ptr) const noexcept {
            if (ptr) {
                auto* connection = static_cast<DBusConnection*>(ptr);
                dbus_connection_close(connection);
                dbus_connection_unref(connection);
            }
        }
    };
    std::unique_ptr<void, ConnectionDeleter> connection_;
    bool systemBus_ = false;
    AuthorizationHandler authorizationHandler_;
    std::unordered_map<std::string, ObjectVTable> objectRegistry_;
    std::mutex registryMutex_;
};

}
