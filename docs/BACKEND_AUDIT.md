# SmithOS Backend Hardening Audit

**Branch:** `fix/backend-foundation-lifecycle`  
**Status:** In progress — code changes require local build and test verification.

## Changes in this audit batch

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

1. PermissionManager is not yet a mandatory authorization gateway for manager APIs or SystemAgent capabilities.
2. Context-aware D-Bus handlers can receive the bus-authenticated sender name, UID, and PID. The identity is not yet connected to PermissionManager, and dispatch does not enforce a decision before invoking existing handlers.
3. Confirmation has no complete approval/expiry/one-time-execution lifecycle bound to exact arguments.
4. PolkitAuthority is not integrated into all privileged manager operations.
5. Process creation, package installation/removal, service mutation, and network mutation need a common authorization boundary before exposure to an untrusted AI process.
6. Filesystem capabilities do not yet enforce a constrained root or protected-path policy.
7. Audit logging is SQLite-backed but not tamper-evident or append-only.
8. Filesystem directory watch methods remain unimplemented.
9. Power suspend/hibernate/shutdown/reboot paths currently fail closed rather than completing a polkit-backed operation.
10. Subprocess lifecycle handling across the codebase still needs a dedicated audit (exec failure reporting, EINTR-safe waits, child reaping, descriptor inheritance, and bounded execution).

## Verification required

Run on the development machine after pulling this branch:

```bash
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
```

The previous baseline was 98/98 tests passing. This audit batch adds regression coverage, but no updated test count or successful build is claimed until the commands above complete on the target build environment.
