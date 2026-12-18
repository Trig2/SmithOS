# SmithOS Security Architecture

## Principles

1. **No Root AI**: The AI engine never runs as root.
2. **No Unrestricted Shell**: The AI never receives unrestricted shell access.
3. **Validate All Commands**: All model-generated commands are validated before execution.
4. **Least Privilege**: Operations execute with minimal required permissions.
5. **Isolated Privileged Operations**: Privileged operations run in isolated services.
6. **Explicit Authorization**: Destructive and privileged operations require explicit user approval.
7. **Audit Logging**: All security-relevant operations are logged.
8. **Credential Protection**: API credentials and secrets are never stored in source code.
9. **Secure IPC**: Inter-process communication uses authentication.
10. **Safe AI Output Handling**: Malicious or malformed AI output is handled safely.

## Operation Classification

Operations are classified by risk level:

1. **Read-only** — No system modification (e.g., list files, read config)
2. **Reversible** — Can be undone (e.g., create file, install package)
3. **Sensitive** — Accesses private data (e.g., read user configs, keychain)
4. **Destructive** — Irreversible data loss (e.g., delete files, remove packages) — **Requires explicit approval**
5. **Privileged** — Requires elevated permissions (e.g., system service control, hardware config) — **Requires explicit approval + polkit elevation**

## Permission Manager

The `PermissionManager` enforces operation classification through policies:

- **Default policies** for all system tools (filesystem, process, application, service, hardware)
- **User-specific permissions** via allow/deny lists
- **Rate limiting** per tool per minute
- **Explicit approval** flag for destructive/privileged operations
- **Policy evaluation** checks: denied users → allowed users → user permissions → default decision

### Default Policy Examples

| Tool | Classification | Default Decision |
|------|---------------|------------------|
| filesystem.list | ReadOnly | Allow |
| filesystem.read | ReadOnly | Allow |
| filesystem.write | Reversible | RequireConfirmation |
| filesystem.delete | Destructive | RequireConfirmation + ExplicitApproval |
| process.list | ReadOnly | Allow |
| process.kill | Destructive | RequireConfirmation + ExplicitApproval |
| application.install | Privileged | RequireElevation + ExplicitApproval |
| service.start | Privileged | RequireElevation + ExplicitApproval |
| service.logs | Sensitive | RequireConfirmation |

## Audit Logger

The `AuditLogger` provides tamper-evident audit trails:

- **Event types**: AuthorizationRequest, AuthorizationGranted, AuthorizationDenied, ToolExecution, ToolSuccess, ToolFailure, PolicyChange, UserLogin, UserLogout, SystemEvent
- **Storage**: SQLite with indexed queries
- **Query**: By user, tool, event type with pagination
- **Thread-safe**: Mutex-protected operations
- **Record fields**: ID, type, timestamp, user, tool, operation, details, success, error message

## Polkit Integration

The `PolkitAuthority` provides secure privilege escalation:

- **Synchronous checks**: `checkAuthorization(actionId, subject)`
- **User interaction**: `obtainAuthorization()` triggers polkit authentication dialog
- **Subjects**: Unix user, Unix process
- **Temporary authorizations**: Cached elevation tokens
- **Actions**: Custom action IDs per privileged operation (e.g., `org.smithos.service.start`)

## Authorization Flow

```
AI Request
    ↓
PermissionManager.classifyOperation() → OperationClass
    ↓
PermissionManager.authorize(request) → AuthorizationResult
    ↓
Decision: Allow / RequireConfirmation / RequireElevation / Deny
    ↓
If RequireElevation:
    PolkitAuthority.obtainAuthorization() → User auth dialog
    ↓
If Allow or Elevated:
    SystemAgent capability executes operation
    ↓
AuditLogger.logToolExecution() → Audit record
```

## Secure IPC

- D-Bus connections use well-known names with `REPLACE_EXISTING` flag
- Method calls validated through registered object vtables
- Signal emission restricted to registered interfaces
- No raw shell command execution exposed to AI

## Credential Handling

- API keys stored in encrypted config (future: keyring integration)
- No secrets in source code or logs
- Audit logs exclude sensitive parameters
- Polkit handles authentication credentials securely

## Implementation Status

| Phase | Component | Status |
|-------|-----------|--------|
| 1 | Error/Result types | ✅ Complete |
| 1 | Structured logging | ✅ Complete |
| 2 | Permission Manager | ✅ Complete |
| 2 | Audit Logger | ✅ Complete |
| 2 | Polkit Authority | ✅ Complete |
| 3 | Filesystem Manager service | 🔄 Planned |
| 3 | Application Manager service | 🔄 Planned |
| 3 | Process Manager service | 🔄 Planned |
| 3 | Service Manager service | 🔄 Planned |
| 4 | AI Engine integration | 🔄 Planned |