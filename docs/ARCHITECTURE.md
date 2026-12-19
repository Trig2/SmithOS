# SmithOS Architecture

## Overview

SmithOS is an AI-native Linux operating system built around a powerful system backend (smithos-core) and an intelligent assistant called Smith AI.

This document describes the backend architecture implemented in Phases 1-2.

## Phase 1 — Foundation

### Core Subsystems

#### 1. Error Handling (`smithos/core/error.hpp`)
- `SmithError`: Structured error with category, code, and message
- `Result<T>`: Type-safe result wrapper for `T` or error
- `Result<void>`: Specialization for void operations
- Error categories: Unknown, Config, Io, Database, Ipc, Permission, Service, NotFound, InvalidArgument

#### 2. Structured Logging (`smithos/core/logging.hpp`)
- `Logger`: Singleton thread-safe logger
- Log levels: Trace, Debug, Info, Warn, Error, Critical
- Output format: `[timestamp] [level] [component] message`
- Macros: `SMITHOS_TRACE`, `SMITHOS_DEBUG`, `SMITHOS_INFO`, `SMITHOS_WARN`, `SMITHOS_ERROR`, `SMITHOS_CRITICAL`

#### 3. Configuration Management (`smithos/core/config.hpp`)
- `Config`: JSON-based configuration using nlohmann::json
- Load/save from file
- Type-safe get/set with `Result<T>`
- Nested object support

#### 4. Service Lifecycle (`smithos/core/service.hpp`, `smithos/core/backend.hpp`)
- `Service`: Abstract base class with lifecycle (initialize/start/stop/shutdown)
- `ServiceState`: Stopped, Starting, Running, Stopping, Failed, Error
- `Backend`: Central coordinator managing service registration and lifecycle
- Thread-safe service registry

#### 5. SQLite Storage (`smithos/storage/database.hpp`)
- `Database`: RAII wrapper around sqlite3
- Prepared statement support with binder lambdas
- Foreign keys enabled by default

#### 6. D-Bus IPC Foundation (`smithos/ipc/dbus.hpp`)
- `DbusConnection`: Wrapper for session/system bus connection
- Well-known name registration
- Signal emission

## Phase 2 — System Infrastructure

### D-Bus IPC Enhancement (`smithos/ipc/dbus.hpp`, `smithos/ipc/dbus.cpp`)
- Object path registration with method/signal vtables
- Synchronous method calls with reply handling
- Asynchronous event processing loop
- Signal emission with typed arguments

### System Agent (`smithos/system/`)
Central system integration layer with capability-based interfaces:

| Capability | Interface | Implementation |
|------------|-----------|----------------|
| Filesystem | `IFileSystemCapability` | `FileSystemCapability` |
| Processes | `IProcessCapability` | `ProcessCapability` |
| Applications | `IApplicationCapability` | `ApplicationCapability` |
| Services | `IServiceCapability` | `ServiceCapability` |
| Hardware | `IHardwareCapability` | `HardwareCapability` |

**Key features:**
- Filesystem: list, read, write, copy, move, delete, search, mkdir
- Processes: list, info, start, terminate, kill (via /proc)
- Applications: list .desktop files, launch, install/remove packages (apt)
- Services: systemd integration via D-Bus (list, start, stop, restart, enable, disable, logs)
- Hardware: CPU, memory, storage, GPU, network interfaces, battery, uptime
- Factory pattern for agent creation

### Permission Manager (`smithos/security/permission_manager.hpp`)
- Operation classification: ReadOnly, Reversible, Sensitive, Destructive, Privileged
- Policy-based authorization with default policies for all system tools
- User-specific allow/deny lists
- Rate limiting support
- Explicit approval requirements for destructive/privileged operations
- Integration point for polkit elevation

### Audit Logger (`smithos/security/audit_logger.hpp`)
- SQLite-backed persistent audit trail
- Event types: AuthorizationRequest/Granted/Denied, ToolExecution/Success/Failure, PolicyChange, UserLogin/Logout, SystemEvent
- Query by user, tool, event type with pagination
- Thread-safe logging

### Polkit Authority (`smithos/security/polkit_authority.hpp`)
- `PolkitAuthority`: Wrapper for polkit authorization
- Synchronous authorization checks
- User interaction support for elevation
- Temporary authorization ID handling
- Unix user/process subject support

## Directory Structure

```
smithos/
├── CMakeLists.txt
├── core/
│   ├── include/smithos/core/
│   │   ├── types.hpp
│   │   ├── error.hpp
│   │   ├── logging.hpp
│   │   ├── config.hpp
│   │   ├── service.hpp
│   │   └── backend.hpp
│   └── src/
│       ├── error.cpp
│       ├── logging.cpp
│       ├── config.cpp
│       ├── service.cpp
│       └── backend.cpp
├── storage/
│   ├── include/smithos/storage/
│   │   └── database.hpp
│   └── src/
│       └── database.cpp
├── ipc/
│   ├── include/smithos/ipc/
│   │   └── dbus.hpp
│   └── src/
│       └── dbus.cpp
├── system/
│   ├── include/smithos/system/
│   │   ├── capabilities.hpp
│   │   ├── agent.hpp
│   │   ├── filesystem_capability.hpp
│   │   ├── process_capability.hpp
│   │   ├── application_capability.hpp
│   │   ├── service_capability.hpp
│   │   └── hardware_capability.hpp
│   └── src/
│       ├── agent.cpp
│       ├── filesystem_capability.cpp
│       ├── process_capability.cpp
│       ├── application_capability.cpp
│       ├── service_capability.cpp
│       └── hardware_capability.cpp
├── security/
│   ├── include/smithos/security/
│   │   ├── permission_manager.hpp
│   │   ├── audit_logger.hpp
│   │   └── polkit_authority.hpp
│   └── src/
│       ├── permission_manager.cpp
│       ├── audit_logger.cpp
│       └── polkit_authority.cpp
├── tests/
│   ├── CMakeLists.txt
│   └── unit/
│       ├── test_error.cpp
│       ├── test_logging.cpp
│       ├── test_config.cpp
│       ├── test_database.cpp
│       ├── test_permission_manager.cpp
│       ├── test_audit_logger.cpp
│       └── test_system_agent.cpp
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SECURITY.md
│   ├── API.md
│   └── DEVELOPMENT.md
└── packaging/
    ├── systemd/
    └── dbus/
```

## Build System
- CMake 3.16+, C++20
- Targets: `smithos_core`, `smithos_storage`, `smithos_ipc`, `smithos_system`, `smithos_security`, `smithos_tests`
- Dependencies: SQLite3, DBus1, GTest, nlohmann_json, polkit-gobject-1

## Testing
- GoogleTest framework
- 41 unit tests covering all core, storage, ipc, system, and security components

## Next Phases

Phase 3 implementation now includes:
- Filesystem, Application, Process, Service, Hardware Monitor, Network, and Power Manager services
- Bounded inotify directory watches using pinned no-follow directory descriptors; D-Bus change notifications are unicast to the authenticated requesting client and never broadcast private paths
- D-Bus caller identity verification, authorization middleware, explicit approval dispatch, and audit integration
- Session-scoped desktop launch broker with versioned IPC, logind session routing, peer credential/executable verification, approval-bound application launch, and XDG autostart supervision
- Bounded broker recovery, stale endpoint cleanup, child signal/descriptor hygiene, deterministic launch working directory, and exited-child reaping

Phase 3 still has explicit completion gates:
- Run filesystem watcher integration tests against a live D-Bus connection and verify `DirectoryChanged` delivery and teardown under concurrent manager shutdown
- Run live graphical-session deployment tests covering two simultaneous sessions for one UID, session switching, logout cleanup, and broker restart
- Verify installation paths, ownership, and autostart behavior on a clean target system
- Preserve fail-closed behavior for privileged operations whose complete approval/elevation workflow is not yet integrated