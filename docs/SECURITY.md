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

The `PermissionManager` evaluates operation policies and returns authorization decisions. Manager D-Bus services now install a mandatory authorization callback: the D-Bus dispatcher resolves the caller UID and invokes the policy check before calling a manager method. Unknown method-to-policy mappings fail closed. Direct in-process calls to manager/capability APIs are not covered by this D-Bus boundary. Current capabilities include:

- **Default policies** for all system tools (filesystem, process, application, service, hardware)
- **User-specific permissions** via allow/deny lists
- **Rate limiting** per tool and user per rolling minute (enforced in `authorize()`)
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

The `AuditLogger` provides a persistent SQLite audit trail. Every manager D-Bus authorization attempt is written before dispatch, including unknown methods, missing caller UIDs, grants, and denials. If the audit write fails, the request is denied (fail-closed). Each manager stores its audit database under `$XDG_STATE_HOME/smithos/audit/` or `$HOME/.local/state/smithos/audit/`, with owner-only directory and database permissions. Tamper-evidence and append-only protection are not yet implemented:

- **Event types**: AuthorizationRequest, AuthorizationGranted, AuthorizationDenied, ToolExecution, ToolSuccess, ToolFailure, PolicyChange, UserLogin, UserLogout, SystemEvent
- **Storage**: SQLite with indexed queries
- **Query**: By user, tool, event type with pagination
- **Thread-safe**: Mutex-protected operations
- **Record fields**: ID, type, timestamp, user, tool, operation, details, success, error message

## Polkit Integration

The `PolkitAuthority` is a low-level wrapper around PolicyKit; it is not yet a complete or integrated privilege-escalation workflow.

- **Synchronous checks**: `checkAuthorization(actionId, subject)`
- **User interaction**: `obtainAuthorization()` requests authorization with user interaction enabled
- **Subjects**: Unix user and Unix process; numeric subject IDs are strictly parsed
- **Temporary authorizations**: The wrapper returns a temporary authorization ID when PolicyKit provides one; the approval authenticator intentionally discards it and uses only the successful authentication result
- **Actions**: Custom action IDs per privileged operation (e.g., `org.smithos.service.start`)
- **Identity requirement**: Subject IDs must be derived from trusted D-Bus/system credentials, never accepted from AI-supplied arguments or an untrusted frontend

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

## Current Security Gaps — Must Be Closed Before Production

The following are known limitations of the current implementation. The architecture principles above describe the intended design, not guarantees that are already enforced end-to-end.

- The D-Bus authorization middleware is wired to each `ManagerService` and checks the caller's daemon-resolved UID against `PermissionManager` before dispatch. Unknown methods and all decisions other than `Allow` are denied. Direct in-process manager and `SystemAgent` capability calls are not covered by this gateway.
- D-Bus identity includes a daemon-resolved UID; PID resolution is best-effort. Authorization middleware receives the daemon-derived caller context plus the decoded, signature-validated typed method arguments. The IPC layer now provides deterministic, type-preserving canonicalization of those arguments (including exact floating-point bit patterns and length-prefixed strings/arrays) so an approval can be bound to the complete call. This helper is not yet wired into the approval manager or a trusted broker; manager policy still denies confirmation/elevation decisions.
- `RequireConfirmation` and `RequireElevation` remain fail-closed decision results. `ApprovalBroker` accepts only daemon-derived D-Bus caller context, delegates human authentication to `PolkitApprovalAuthenticator`, and audits before committing a decision to the in-memory, one-time `ApprovalManager`. `ApprovalService` now exposes `ListPending`, `Approve`, and `Deny` on the system bus. Listing requires a separate interactive PolicyKit action (`org.smithos.approval.list`) and is audited; returned rows contain request ID, requester principal, operation, expiry, argument count, then key/value pairs as a flat `as` array. Decisions are routed through the broker and never execute operations. The service currently accepts externally owned manager, audit logger, and PolicyKit authority instances; the caller must initialize the audit logger before starting it. This is an IPC/authentication foundation, not a production approval workflow: there is no trusted SmithOS approval UI, no proof that a caller displayed the immutable operation details before asking the user to authenticate, and no typed-argument-to-approval request adapter or manager execution/consume integration. PolicyKit authenticates the caller, but does not itself validate consent to the exact operation. Keep all mutation operations fail-closed until a trusted UI, exact request binding, and execution-time single-use consumption are integrated and tested.
- `PolkitAuthority` is not yet wired into each privileged manager operation. Its subject parameter is a caller-supplied API input, so integrations must construct it from daemon-verified caller credentials; the wrapper itself does not authenticate the subject string.
- `ProcessManager::StartProcess` accepts an executable and arguments. It does not invoke a shell, but exposing arbitrary process creation without an authorization gate is still powerful and must remain unavailable to untrusted callers.
- Direct process and desktop-application launch remain disabled when the backend runs as root. Do not remove this guard or execute client-selected programs with backend credentials. A separate unprivileged session broker, versioned protocol, logind session resolver, per-session socket, peer executable/credential checks, approval-bound application launch route, audit records, XDG autostart supervisor, stale-socket recovery, child signal hygiene, and child reaping are implemented. However, real multi-session desktop activation/restart verification remains outstanding; see [USER_SESSION_BROKER.md](USER_SESSION_BROKER.md). Keep the root-launch denial until that integration gate is satisfied.
- Filesystem capabilities accept arbitrary paths and do not yet enforce per-user roots, sandbox boundaries, or protected-path policy.
- Package install/remove and service/network mutation calls are denied by the D-Bus gateway until a matching policy decision is `Allow`; no confirmation/elevation workflow is connected yet.
- Audit records are stored in per-manager SQLite databases and manager D-Bus authorization fails closed if an audit write fails. Tamper-evidence, append-only enforcement, and retention controls are not implemented. Direct in-process capability operations are not yet routed through the audit gateway.
- `FilesystemManager::watchDirectory()` and `unwatchDirectory()` are placeholders and return `not implemented`.
- Power suspend/hibernate/shutdown/reboot currently fail closed with a permission error; a complete polkit-backed execution path is not implemented.

Until these gaps are closed, do not describe the backend as securely enforcing AI system-operation permissions and do not expose mutation-capable manager interfaces to an untrusted AI process.

## Implementation Status

| Phase | Component | Status |
|-------|-----------|--------|
| 1 | Error/Result types | ✅ Complete |
| 1 | Structured logging | ✅ Complete |
| 2 | Permission Manager | 🟡 Enforced for manager D-Bus calls; direct capability calls and approval/elevation remain open |
| 2 | Audit Logger | 🟡 SQLite logging implemented; tamper-evidence incomplete |
| 2 | One-time approval primitive | 🟡 In-memory binding, expiry and single-use implemented; broker and audited D-Bus endpoint added; trusted UI, typed request adapter and manager integration pending |
| 2 | Polkit Authority | 🟡 Wrapper, approval authenticator and authenticated approval endpoint implemented; trusted UI and manager integration incomplete |
| 3 | Filesystem Manager service | 🟡 Core operations, path confinement, inotify watch lifecycle, caller-home D-Bus watch methods, and typed DirectoryChanged signals implemented; integration validation pending |
| 3 | Application Manager service | 🟡 Broker-routed approved desktop launch and audit implemented; live multi-session activation verification outstanding |
| 3 | Process Manager service | 🟡 Process inspection and pidfd-based termination implemented; arbitrary process launch remains denied at the privileged boundary |
| 3 | Service Manager service | 🟡 Read operations implemented; mutations remain fail-closed pending complete approval/elevation integration |
| 3 | Hardware Monitor service | ✅ Read-only hardware telemetry implemented |
| 3 | Network Manager service | 🟡 Read operations implemented; network mutations remain fail-closed |
| 3 | Power Manager service | 🟡 Read operations implemented; privileged power-state changes remain fail-closed |
| 4 | AI Engine integration | 🔄 Planned |