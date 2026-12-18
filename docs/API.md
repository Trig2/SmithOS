# SmithOS API Reference

## Core API

### Error Handling
```cpp
namespace smithos::core {
    enum class ErrorCategory { ... };
    class SmithError { ... };
    template<typename T> class Result { ... };
    template<> class Result<void> { ... };
}
```

### Logging
```cpp
namespace smithos::core {
    enum class LogLevel { Trace, Debug, Info, Warn, Error, Critical };
    class Logger { ... };
}
```

### Configuration
```cpp
namespace smithos::core {
    class Config {
        Result<void> load(const std::string& path);
        Result<void> save(const std::string& path);
        template<typename T> Result<T> get(const std::string& key) const;
        Result<void> set(const std::string& key, const nlohmann::json& value);
        bool has(const std::string& key) const;
        const nlohmann::json& data() const;
    };
}
```

### Service Lifecycle
```cpp
namespace smithos::core {
    enum class ServiceState { Stopped, Starting, Running, Stopping, Failed, Error };
    class Service {
        virtual Result<void> initialize() = 0;
        virtual Result<void> start() = 0;
        virtual Result<void> stop() = 0;
        virtual Result<void> shutdown() = 0;
        virtual bool isHealthy() const = 0;
        const std::string& id() const;
        ServiceState state() const;
        void setState(ServiceState);
    };
    class Backend {
        static Backend& instance();
        Result<void> initialize();
        Result<void> start();
        Result<void> stop();
        Result<void> shutdown();
        Result<void> registerService(std::shared_ptr<Service>);
        Result<void> unregisterService(const std::string& id);
        std::shared_ptr<Service> service(const std::string& id);
        std::vector<std::shared_ptr<Service>> services() const;
        Config& config();
        bool isRunning() const;
    };
}
```

### Storage
```cpp
namespace smithos::storage {
    class Database {
        Result<void> open(const std::string& path);
        void close();
        bool isOpen() const;
        Result<void> execute(const std::string& sql);
        template<typename Binder> Result<void> execute(const std::string& sql, Binder binder);
    };
}
```

### D-Bus IPC
```cpp
namespace smithos::ipc {
    using DBusValue = std::variant<std::string, bool, int32_t, uint32_t,
                                    int64_t, uint64_t, double,
                                    std::vector<std::string>>;
    struct DBusCallContext {
        std::string sender;       // D-Bus unique name
        uint32_t userId;          // UID authenticated by the bus daemon
        uint32_t processId;       // PID authenticated by the bus daemon, when available
        bool hasUnixUser;
        bool hasUnixProcess;
    };
    struct DBusMethodInfo {
        std::string name;
        std::string inArgs;
        std::string outArgs;
        std::function<Result<std::vector<std::string>>(const std::vector<std::string>&)> handler;
        std::function<Result<std::vector<DBusValue>>(const std::vector<DBusValue>&)> typedHandler;
        std::function<Result<std::vector<DBusValue>>(const DBusCallContext&,
            const std::vector<DBusValue>&)> contextHandler;
    };
    struct DBusSignalInfo {
        std::string name;
        std::string args;
    };
    class DbusConnection {
        Result<void> connect(bool systemBus);
        void disconnect();
        bool isConnected() const;
        Result<void> requestName(const std::string& name);
        Result<void> registerObject(const std::string& path,
                                    const std::string& interface,
                                    const std::vector<DBusMethodInfo>& methods,
                                    const std::vector<DBusSignalInfo>& signals);
        Result<void> unregisterObject(const std::string& path);
        Result<void> emitSignal(const std::string& interface,
                                const std::string& member,
                                const std::string& path);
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
    };
}
```

## System API

### Capabilities
```cpp
namespace smithos::system {
    enum class OperationClass { ReadOnly, Reversible, Sensitive, Destructive, Privileged };
    
    struct FileInfo { ... };
    struct ProcessInfo { ... };
    struct ApplicationInfo { ... };
    struct ServiceInfo { ... };
    struct HardwareInfo { ... };
    struct NetworkInfo { ... };
    struct PowerInfo { ... };

    class IFileSystemCapability {
        virtual Result<std::vector<FileInfo>> listDirectory(const std::string& path) = 0;
        virtual Result<FileInfo> getFileInfo(const std::string& path) = 0;
        virtual Result<std::vector<FileInfo>> searchFiles(const std::string& pattern, const std::string& rootPath) = 0;
        virtual Result<void> copyFile(const std::string& src, const std::string& dst) = 0;
        virtual Result<void> moveFile(const std::string& src, const std::string& dst) = 0;
        virtual Result<void> deleteFile(const std::string& path, bool recursive) = 0;
        virtual Result<void> createDirectory(const std::string& path) = 0;
        virtual Result<std::string> readFile(const std::string& path) = 0;
        virtual Result<void> writeFile(const std::string& path, const std::string& content) = 0;
    };

    class IProcessCapability {
        virtual Result<std::vector<ProcessInfo>> listProcesses() = 0;
        virtual Result<ProcessInfo> getProcessInfo(int pid) = 0;
        virtual Result<int> startProcess(const std::string& command, const std::vector<std::string>& args) = 0;
        virtual Result<void> terminateProcess(int pid, int signal = 15) = 0;
        virtual Result<void> killProcess(int pid) = 0;
    };

    class IApplicationCapability {
        virtual Result<std::vector<ApplicationInfo>> listApplications() = 0;
        virtual Result<ApplicationInfo> getApplicationInfo(const std::string& id) = 0;
        virtual Result<int> launchApplication(const std::string& id) = 0;
        virtual Result<void> terminateApplication(int pid) = 0;
        virtual Result<void> installPackage(const std::string& packageName) = 0;
        virtual Result<void> removePackage(const std::string& packageName) = 0;
    };

    class IServiceCapability {
        virtual Result<std::vector<ServiceInfo>> listServices() = 0;
        virtual Result<ServiceInfo> getServiceInfo(const std::string& name) = 0;
        virtual Result<void> startService(const std::string& name) = 0;
        virtual Result<void> stopService(const std::string& name) = 0;
        virtual Result<void> restartService(const std::string& name) = 0;
        virtual Result<void> enableService(const std::string& name) = 0;
        virtual Result<void> disableService(const std::string& name) = 0;
        virtual Result<std::string> getServiceLogs(const std::string& name, int lines = 100) = 0;
    };

    class IHardwareCapability {
        virtual Result<HardwareInfo> getHardwareInfo() = 0;
        virtual Result<std::vector<NetworkInfo>> getNetworkInfo() = 0;
        virtual Result<PowerInfo> getPowerInfo() = 0;
        virtual Result<std::string> getSystemUptime() = 0;
    };
}
```

### System Agent
```cpp
namespace smithos::system {
    class SystemAgent {
        virtual Result<void> initialize() = 0;
        virtual Result<void> shutdown() = 0;
        virtual IFileSystemCapability* filesystem() = 0;
        virtual IProcessCapability* processes() = 0;
        virtual IApplicationCapability* applications() = 0;
        virtual IServiceCapability* services() = 0;
        virtual IHardwareCapability* hardware() = 0;
        virtual bool isHealthy() const = 0;
    };
    class SystemAgentFactory {
        static Result<std::unique_ptr<SystemAgent>> create();
    };
}
```

## Security API

### Permission Manager
```cpp
namespace smithos::security {
    enum class OperationClass { ReadOnly, Reversible, Sensitive, Destructive, Privileged };
    enum class PermissionDecision { Allow, Deny, RequireConfirmation, RequireElevation };

    struct PermissionPolicy {
        std::string toolName;
        OperationClass classification;
        PermissionDecision defaultDecision;
        std::vector<std::string> allowedUsers;
        std::vector<std::string> deniedUsers;
        bool requireExplicitApproval = false;
        int rateLimitPerMinute = 0;
    };

    struct AuthorizationRequest {
        std::string requestId;
        std::string toolName;
        std::string userId;
        std::string operation;
        std::map<std::string, std::string> arguments;
        OperationClass classification;
        std::chrono::system_clock::time_point timestamp;
    };

    struct AuthorizationResult {
        PermissionDecision decision;
        std::string reason;
        bool requiresConfirmation = false;
        bool requiresElevation = false;
        std::string confirmationId;
    };

    class PermissionManager {
        Result<void> initialize(const std::shared_ptr<smithos::core::Config>& config);
        Result<void> loadPolicies();
        Result<AuthorizationResult> authorize(const AuthorizationRequest& request);
        Result<void> addPolicy(const PermissionPolicy& policy);
        Result<void> removePolicy(const std::string& toolName);
        Result<PermissionPolicy> getPolicy(const std::string& toolName) const;
        Result<void> setUserPermission(const std::string& userId, const std::string& toolName, bool allowed);
        Result<bool> checkUserPermission(const std::string& userId, const std::string& toolName) const;
        OperationClass classifyOperation(const std::string& toolName, const std::string& operation) const;
    };
}
```

### Audit Logger
```cpp
namespace smithos::security {
    enum class AuditEventType {
        AuthorizationRequest, AuthorizationGranted, AuthorizationDenied,
        ToolExecution, ToolSuccess, ToolFailure,
        PolicyChange, UserLogin, UserLogout, SystemEvent
    };

    struct AuditRecord {
        std::string id;
        AuditEventType type;
        std::chrono::system_clock::time_point timestamp;
        std::string userId;
        std::string toolName;
        std::string operation;
        std::string details;
        bool success;
        std::string errorMessage;
    };

    class AuditLogger {
        Result<void> initialize(const std::string& dbPath);
        void shutdown();
        Result<void> log(const AuditRecord& record);
        Result<void> logAuthorizationRequest(const std::string& requestId, const std::string& userId,
                                              const std::string& toolName, const std::string& operation,
                                              const std::string& details, bool granted);
        Result<void> logToolExecution(const std::string& userId, const std::string& toolName,
                                       const std::string& operation, const std::string& details,
                                       bool success, const std::string& errorMessage = "");
        Result<void> logPolicyChange(const std::string& userId, const std::string& toolName,
                                      const std::string& oldPolicy, const std::string& newPolicy);
        Result<std::vector<AuditRecord>> query(const std::string& userId = "",
                                               const std::string& toolName = "",
                                               AuditEventType type = AuditEventType::AuthorizationRequest,
                                               int limit = 100, int offset = 0);
    };
}
```

### Polkit Authority
```cpp
namespace smithos::security {
    class PolkitAuthority {
        Result<void> initialize();
        void shutdown();
        Result<bool> checkAuthorization(const std::string& actionId,
                                         const std::string& subjectType = "unix-user",
                                         const std::string& subjectId = "",
                                         bool allowUserInteraction = true);
        Result<std::string> obtainAuthorization(const std::string& actionId,
                                                 const std::string& subjectType = "unix-user",
                                                 const std::string& subjectId = "",
                                                 const std::string& message = "",
                                                 const std::string& details = "");
    };
}
```