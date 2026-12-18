# SmithOS Development Guide

## Building

```bash
cd smithos
cmake -S . -B build
cmake --build build -j$(nproc)
```

## Running the Backend Daemon

The backend daemon starts the default security and manager services on the **system D-Bus**, then waits for `SIGINT` or `SIGTERM` before shutting them down in reverse dependency order.

The system bus only permits explicitly authorized processes to own well-known service names. Install the SmithOS D-Bus policy once:

```bash
sudo install -D -m 0644 packaging/dbus-1/system.d/org.smithos.conf \
  /etc/dbus-1/system.d/org.smithos.conf
sudo systemctl reload dbus
```

Run the daemon with root privileges so it can own the SmithOS system service names:

```bash
sudo ./build/bin/smithos-daemon
```

Stop it with `Ctrl+C` or send `SIGTERM` from another terminal. The policy permits root to own `org.smithos.*` names and permits desktop clients to send requests to those names; individual manager methods remain subject to SmithOS caller-identity, permission, and audit checks. Do not run the daemon as an ordinary user on the system bus or broaden the `own` rule to all users. The current target runs in the foreground; systemd service installation remains separate deployment work.

## Running Tests

```bash
cd smithos/build
./bin/smithos_tests
```

## Code Style

- C++20 standard
- 4-space indentation
- No tabs
- Header guards: `#pragma once`
- Namespaces: `smithos::<subsystem>`
- Error handling: `Result<T>` for all fallible operations
- Logging: Use `SMITHOS_INFO`, `SMITHOS_ERROR`, etc. macros

## Project Structure

```
smithos/
├── CMakeLists.txt          # Root CMake
├── core/                   # Core backend (logging, config, service lifecycle)
├── storage/                # SQLite database wrapper
├── ipc/                    # D-Bus IPC foundation
├── system/                 # System Agent and capabilities
├── security/               # Permission Manager, Audit Logger, Polkit
├── tests/                  # GoogleTest unit tests
├── docs/                   # Documentation
├── packaging/              # systemd, dbus service files (future)
└── desktop/                # Desktop UI placeholder (future)
```

## Adding a New Service

1. Create header in `core/include/smithos/core/` (or appropriate subsystem)
2. Inherit from `smithos::core::Service`
3. Implement all pure virtual methods
4. Add source file to appropriate `CMakeLists.txt`
5. Register with `Backend::instance().registerService()`

## Adding a Capability

1. Add interface to `system/include/smithos/system/capabilities.hpp`
2. Create implementation header in `system/include/smithos/system/`
3. Implement in `system/src/`
4. Add to `SystemAgentImpl` in `system/src/agent.cpp`
5. Update `system/CMakeLists.txt`

## Adding a Permission Policy

```cpp
PermissionPolicy policy;
policy.toolName = "my.tool";
policy.classification = OperationClass::Reversible;
policy.defaultDecision = PermissionDecision::RequireConfirmation;
policy.requireExplicitApproval = true;

permissionManager.addPolicy(policy);
```

## Adding Audit Logging

```cpp
auditLogger.logToolExecution("user123", "my.tool", "action", "details", true);
auditLogger.logAuthorizationRequest("req-456", "user123", "my.tool", "action", "details", true);
```

## Adding Tests

1. Create test file in `tests/unit/`
2. Include `<gtest/gtest.h>` and relevant headers
3. Use `TEST(TestSuiteName, TestName)` macro
4. Tests are auto-discovered by CMake

## Dependencies

| Library | Purpose | CMake Target |
|---------|---------|--------------|
| SQLite3 | Embedded database | `SQLite::SQLite3` |
| DBus1 | System IPC | `dbus-1` |
| GTest | Unit testing | `GTest::gtest`, `GTest::gtest_main` |
| nlohmann_json | JSON parsing | Header-only |
| polkit-gobject-1 | Privilege escalation | `${POLKIT_GOBJECT_1_LIBRARIES}` |

All dev packages available on Ubuntu 26.04:
```bash
sudo apt install libsqlite3-dev libdbus-1-dev libgtest-dev nlohmann-json3-dev libpolkit-gobject-1-dev
```

## Phase 2 Development Notes

### System Agent Capabilities
Each capability is an independent interface:
- `IFileSystemCapability` - file operations
- `IProcessCapability` - process management
- `IApplicationCapability` - app launching and package management
- `IServiceCapability` - systemd service control
- `IHardwareCapability` - hardware monitoring

### Permission Manager Integration
```cpp
auto pm = std::make_shared<PermissionManager>();
pm->initialize(config);

AuthorizationRequest req;
req.requestId = generateId();
req.toolName = "filesystem.delete";
req.userId = currentUser;
req.operation = "delete";
req.classification = OperationClass::Destructive;

auto result = pm->authorize(req);
if (result.value().decision == PermissionDecision::RequireConfirmation) {
    // Request user confirmation
}
if (result.value().decision == PermissionDecision::RequireElevation) {
    // Use PolkitAuthority to elevate
}
```

### Polkit Actions
Define custom polkit actions in `/usr/share/polkit-1/actions/org.smithos.policy`:
```xml
<action id="org.smithos.service.start">
  <description>Start system service</description>
  <message>Authentication required to start system service</message>
  <defaults>
    <allow_any>no</allow_any>
    <allow_inactive>no</allow_inactive>
    <allow_active>auth_admin</allow_active>
  </defaults>
</action>
```

### Audit Logger Queries
```cpp
// Get all failed tool executions for a user
auto results = auditLogger.query("user123", "", AuditEventType::ToolFailure, 100, 0);

// Get all policy changes
auto results = auditLogger.query("", "", AuditEventType::PolicyChange, 50, 0);
```

## Debugging

### Enable Trace Logging
```cpp
smithos::core::Logger::instance().setLevel(smithos::core::LogLevel::Trace);
```

### D-Bus Monitoring
```bash
dbus-monitor --system
dbus-monitor --session
```

### Process Inspection
```bash
# Check /proc reading
cat /proc/1/status
cat /proc/1/stat
```

## Common Issues

### "dbus connection is not open"
Ensure `DbusConnection::connect(true/false)` is called before other operations.

### "polkit authority not initialized"
Call `PolkitAuthority::initialize()` before authorization checks.

### "database not initialized"
Call `AuditLogger::initialize(dbPath)` before logging.

### Permission denied on /proc
Some /proc entries require root. ProcessCapability handles this gracefully by skipping unreadable processes.

### CMake can't find polkit-gobject-1
Ensure `libpolkit-gobject-1-dev` is installed and pkg-config can find it:
```bash
pkg-config --cflags --libs polkit-gobject-1
```