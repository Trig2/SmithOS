# SmithOS

AI-native Linux operating system backend.

## Status: Phase 2 Complete — System Infrastructure

### Implemented Subsystems

| Library | Components | Purpose |
|---------|------------|---------|
| `smithos_core` | Error/Result, Logger, Config, Service, Backend | Central backend coordinator with lifecycle management |
| `smithos_storage` | Database (SQLite wrapper) | Persistent storage foundation for AI memory |
| `smithos_ipc` | DbusConnection (enhanced) | D-Bus object registration, method calls, signals |
| `smithos_system` | SystemAgent + 5 capabilities | Filesystem, Process, Application, Service, Hardware |
| `smithos_security` | PermissionManager, AuditLogger, PolkitAuthority | Authorization, audit trails, privilege escalation |
| `smithos_managers` | Filesystem, Application, Process, Service, Hardware, Network, Power | System manager services |
| `smithos_tests` | 90 unit tests | Full test coverage |

### Architecture

```
smithos-core (static lib)
├── smithos::core::Error / Result<T>
├── smithos::core::Logger
├── smithos::core::Config
├── smithos::core::Service / Backend
smithos-storage (static lib)
├── smithos::storage::Database
smithos-ipc (static lib)
├── smithos::ipc::DbusConnection (registerObject, callMethod, emitSignal)
smithos-system (static lib)
├── smithos::system::SystemAgent
├── smithos::system::FileSystemCapability
├── smithos::system::ProcessCapability
├── smithos::system::ApplicationCapability
├── smithos::system::ServiceCapability (systemd via D-Bus)
└── smithos::system::HardwareCapability
smithos-security (static lib)
├── smithos::security::PermissionManager (operation classification)
├── smithos::security::AuditLogger (SQLite audit trail)
└── smithos::security::PolkitAuthority (privilege escalation)
smithos-managers (static lib)
├── smithos::managers::FilesystemManager
├── smithos::managers::ApplicationManager
├── smithos::managers::ProcessManager
├── smithos::managers::ServiceManager
├── smithos::managers::HardwareMonitor
├── smithos::managers::NetworkManager
└── smithos::managers::PowerManager
```

### Quick Start

```bash
# Build
cmake -S . -B build
cmake --build build -j$(nproc)

# Run tests
./build/bin/smithos_tests
```

### Requirements

- Ubuntu 26.04 LTS (or compatible)
- CMake 3.16+
- C++20 compiler (GCC 13+ or Clang 16+)
- libsqlite3-dev, libdbus-1-dev, libgtest-dev, nlohmann-json3-dev, libpolkit-gobject-1-dev

### Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [API Reference](docs/API.md)
- [Development Guide](docs/DEVELOPMENT.md)

### Next: Phase 3 — System Managers

- Filesystem Manager service
- Application Manager service
- Process Manager service
- Service Manager service
- Hardware and System Monitor service
- Network and Power management