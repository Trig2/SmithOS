# SmithOS Backend Hardening Audit

**Branch:** `fix/backend-foundation-lifecycle`  
**Status:** In progress — code changes require local build and test verification.

## Changes in this audit batch

- Added a D-Bus authorization middleware hook that resolves the caller UID through the bus daemon and runs before registered manager handlers.
- Wired every `ManagerService` to its own `PermissionManager` instance using built-in policies. Known read-only manager operations are mapped to explicit policies; unknown methods fail closed.
- Confirmation and elevation decisions are denied at the D-Bus boundary until a real approval/Polkit execution flow exists.
- Added a transport regression test proving a denied authorization decision prevents the target handler from running.
- Integrated the SQLite AuditLogger into every ManagerService authorization callback. Grants, policy denials, unknown methods, and missing-UID attempts are recorded before dispatch; an audit write failure blocks the call. Audit databases are stored per manager under the user's state directory with owner-only permissions.
- Serialized AuditLogger initialization, shutdown, writes, and queries with its mutex to avoid database-handle races during service lifecycle transitions.
- Updated the security documentation to distinguish D-Bus enforcement from direct in-process capability access.

- Corrected the `ProcessManager::StartProcess` D-Bus handler to decode its declared `as` argument as a string array and return an `int32` PID.
- Rejected empty process executable names and unsafe termination inputs (PID 0/1/negative values, signal 0, and out-of-range signals) in both the manager and SystemAgent process capability implementations.
- Validated D-Bus object paths, interface names, method names, signal names, and signatures during object registration.
- Restricted signal emission to signals declared on the registered object/interface.
- Added a constructor for `DBusMethodInfo` so optional legacy and typed handlers are explicit and compiler missing-field warnings are avoided.
- Implemented the configured per-tool/per-user rolling-minute authorization rate limit.
- Made `requireExplicitApproval` effective even when a policy's default decision is Allow; elevation policies marked for explicit approval now request both confirmation and elevation.
- Added validation for security policy JSON structure, enum ranges, user lists, and non-negative rate limits before applying loaded policies.
- Removed known unused callback parameters and an unused helper reported by the recent build output.
- Added regression tests for the new validation and policy behavior.

## Security limitations still open

These are architectural gaps, not issues that should be hidden by passing unit tests:

1. The new PermissionManager gateway protects manager D-Bus calls only. Direct in-process manager and SystemAgent capability calls are not yet guarded.
2. D-Bus UID identity is required for authorization; PID resolution is best-effort. The gateway currently uses built-in policies only; runtime configuration injection is not yet wired.
3. Confirmation has no complete approval/expiry/one-time-execution lifecycle bound to exact arguments.
4. PolkitAuthority is not integrated into all privileged manager operations.
5. Mutating operations that require confirmation/elevation are currently denied at the D-Bus boundary. They need a secure approval lifecycle and Polkit integration before they can be enabled.
6. Filesystem capabilities do not yet enforce a constrained root or protected-path policy.
7. Manager D-Bus authorization decisions are now audited to SQLite and fail closed on audit-write errors, but the log is not tamper-evident or append-only. Direct in-process capability operations are not yet audited.
8. Filesystem directory watch methods remain unimplemented.
9. Power suspend/hibernate/shutdown/reboot paths currently fail closed rather than completing a polkit-backed operation.
10. Subprocess lifecycle handling across the codebase still needs a dedicated audit (exec failure reporting, EINTR-safe waits, child reaping, descriptor inheritance, and bounded execution).

## Verification required

Run on the development machine after pulling this branch:

```bash
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
```

The previous verified baseline was 103/103 tests passing before this authorization middleware batch. The new middleware regression test and integration changes require a fresh local build and test run; no success is claimed until the commands above complete.


## Approval execution gate (new; not yet wired to managers)

- Added an internal `ApprovalExecutionGate` that records an execution preflight before consuming an approval, checks the exact requester principal, operation, and canonical argument map through `ApprovalManager::consume`, then invokes the supplied executor only after successful one-time consumption.
- The gate records executor success/failure. If the preflight audit write fails, the approval remains unconsumed and the executor is not called. If the executor fails, the approval remains consumed to prevent replay.
- If the post-execution audit write fails, the gate reports the audit failure and explicitly does not imply that an already-run operation was rolled back.
- Added unit tests for approved execution, missing approval, modified arguments, executor failure/replay prevention, and audit unavailability.
- Added `ApprovalRequestFactory` to convert signature-validated typed D-Bus arguments into deterministic, type-preserving canonical bindings while requiring the requester principal to be supplied by trusted backend code. Tests cover identity/operation validation, lifetime bounds, and type distinctions.
- Added the factory source and its unit tests to the security and test build targets. This adapter is not yet connected to `ManagerService`; manager mutations remain denied.
- This is a security primitive, not a completed end-to-end workflow. No manager operation is wired to it yet. The trusted backend must construct the requester identity and canonical argument binding; neither may come from an untrusted D-Bus payload. Mutating operations remain fail-closed pending that integration and end-to-end validation.


## Shared security runtime (new; local verification pending)

- Added `SecurityRuntime` as a single owner for the approval manager, approval audit logger, PolicyKit authority, D-Bus `ApprovalService`, and approval execution gate.
- The runtime initializes a dedicated owner-only audit database at `$XDG_STATE_HOME/smithos/audit/approvals.sqlite` (or the equivalent under `$HOME/.local/state`), then initializes the approval service. Startup exposes the authenticated approval D-Bus endpoint; shutdown stops it before closing the audit database.
- Added trusted in-process `requestApproval` and `executeApproved` entry points. Request creation uses `ApprovalRequestFactory`; execution uses `ApprovalExecutionGate`. These methods are not D-Bus methods and must only be called by trusted backend code that assigns the requester principal itself.
- Added `BackendComposition` as the default composition root: it creates one `SecurityRuntime` plus all seven manager services and registers them with a supplied `Backend`. Registration rolls back already-added services if a later registration fails. Backend lifecycle priorities ensure the security runtime starts before managers and stops after them.
- The composition root is a library entry point, not yet a running daemon executable: no `main()` currently invokes it. It also does **not** yet inject `SecurityRuntime` into individual manager dispatch paths. Manager mutations remain fail-closed until the approval workflow is integrated and tested end to end.
- Added composition tests for the default service set and security-before-manager lifecycle priority.
