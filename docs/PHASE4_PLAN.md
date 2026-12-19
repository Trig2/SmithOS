# Phase 4 — Application Runtime and Execution Environment

## Objective

Build a unified, security-conscious application runtime on top of the Phase 1–3 backend. The runtime owns application identity, validated registration, launch orchestration, execution state, and lifecycle coordination. It must integrate with the existing Application Manager, Process Manager, SecurityRuntime, audit facilities, and per-logind-session launch broker rather than duplicating them.

Phase 3 remains implementation-incomplete at its integration gates. Its outstanding graphical-session and filesystem D-Bus integration gates remain open and must not be represented as passed by Phase 4 work.

## Security invariants

1. Never execute application-supplied command strings through a shell.
2. Never let a privileged backend launch a desktop application with backend credentials.
3. Graphical launches must use the verified per-session broker. Do not bypass logind session identity, peer credential checks, approval binding, or endpoint validation.
4. Treat desktop files and application metadata as untrusted input. Validate identifiers, file type, ownership, permissions, size, and supported fields before use.
5. Do not claim sandboxing until the isolation mechanism is implemented, configured fail-closed, and tested.
6. Do not expose arbitrary executable launch to untrusted D-Bus callers. Authorization and audit must happen before dispatch; mutation remains fail-closed where approval integration is incomplete.
7. Bound resource use: metadata sizes, registry entries, concurrent launches, IPC payloads, and lifecycle work.
8. Preserve process-incarnation safety when tracking or signaling processes; a PID alone is not a durable identity.

## Scope and workstreams

### 4.1 Runtime architecture and contracts
- Define application identity, immutable application metadata, execution request, execution handle, runtime state, and typed errors.
- Define clear ownership boundaries between registry, runtime coordinator, Application Manager, Process Manager, SecurityRuntime, and session broker.
- Specify state transitions and concurrency rules.
- Keep interfaces independent of desktop toolkit and package manager.

### 4.2 Application registry
- Introduce a bounded registry keyed by validated desktop/application ID.
- Validate metadata at ingestion and prevent path traversal, symlink substitution, unsafe ownership/modes, and ambiguous duplicate IDs.
- Support deterministic lookup and refresh semantics.
- Keep discovery separate from execution.

### 4.3 Execution orchestration
- Route graphical launches through the existing per-session broker only.
- Carry caller/session identity and request correlation through the launch path.
- Validate the registered application at execution time; do not trust stale registry data.
- Return a typed execution handle and distinguish rejected, accepted, running, exited, and failed outcomes.
- Do not add a fallback direct process-launch path in the privileged daemon.

### 4.4 Lifecycle and supervision
- Track process identity using PID plus start-time/pidfd-backed incarnation data where available.
- Model launch, running, stopping, exited, and failed states with explicit legal transitions.
- Handle child exit, unexpected termination, cancellation, and shutdown without PID-reuse races.
- Add bounded restart policy only for applications explicitly configured as restartable; avoid restart loops.

### 4.5 Isolation and resource governance
- Select and document Linux isolation primitives before implementation (for example systemd transient user services/scopes, cgroups v2, namespaces, and seccomp where appropriate).
- Establish per-application resource limits and safe defaults.
- Fail closed when a requested isolation profile cannot be applied.
- Do not describe ordinary process spawning or a systemd scope as a complete security sandbox.

#### Required cgroup-v2 launch architecture

- The session broker is deliberately unprivileged and must not receive general cgroup-management authority. The privileged backend service also retains `ProtectControlGroups=true`; do not weaken this hardening to make direct cgroup writes convenient.
- Use a systemd transient scope created through the system systemd manager for each approved application. The scope must be bound to the verified session UID and carry explicit `MemoryMax`, `CPUQuotaPerSecUSec`/period, and `TasksMax` properties derived from a validated server-selected profile. Do not accept arbitrary unit properties from D-Bus callers.
- A normal spawn-then-attach sequence is unsafe: application code could run before systemd moves the PID into the scope. The broker therefore needs a two-stage launch handshake. It spawns the fixed exec guard with a close-on-exec release pipe; the guard applies `no_new_privs` and rlimits, then blocks before `execve`. The broker returns the blocked PID and a launch nonce to the privileged backend. The backend verifies the PID incarnation and session binding, asks systemd to create the transient scope containing that PID, waits for successful scope activation, then sends an authenticated release operation to the broker. Only then may the guard execute the application. Any timeout, identity mismatch, scope failure, or release failure must kill/reap the blocked helper and fail the launch.
- The broker must retain exclusive ownership of the release pipe; never expose its descriptor to the backend or application. The backend-to-broker release operation must be bound to the original broker peer, request nonce, PID incarnation, and exact session. A stale or duplicate release must be rejected.
- The backend must verify the resulting unit's cgroup membership and effective controller values before releasing execution. If systemd/cgroup v2 is unavailable, the requested controller is unsupported, or properties cannot be verified, fail closed.
- The runtime now has a pure typed configuration builder for resource-constrained transient scopes. It validates non-root UID, session identifier, PID incarnation inputs, profile bounds, and converts the configured CPU quota/period into systemd `CPUQuotaPerSecUSec` without floating-point arithmetic. It returns a deterministic per-process scope name plus `MemoryMax` and `TasksMax` values. This is configuration preparation only: no systemd D-Bus call, cgroup attachment, effective-property verification, launch barrier, or release protocol is implemented by this builder; it must not be treated as enforcement.
- A `SystemdTransientScopeManager` now submits `StartTransientUnit` over the system bus using typed `PIDs`, `MemoryMax`, `CPUQuotaPerSecUSec`, and `TasksMax` properties. It uses bounded D-Bus calls, waits for the unit to become active, verifies the target PID's `/proc` start time and UID before and after attachment, checks the exact cgroup membership, and compares `cpu.max`, `memory.max`, and `pids.max` with the requested values. Verification failure requests scope cleanup and returns an error. The API is explicitly named `createForBlockedProcess`: its caller must keep the exec guard blocked throughout. It is not wired into launch yet, does not implement the broker release barrier, does not independently verify logind session membership, and does not enforce private `/tmp` or the profile's file-size limit. The existing unavailable enforcer remains the production launch gate; this manager is not yet proof of end-to-end isolation.
- Scope cleanup and process exit reconciliation must be explicit. A transient scope provides resource governance, not a complete security sandbox; namespaces, seccomp, filesystem restrictions, and private `/tmp` remain separate controls.

### 4.6 Security, observability, and integration
- Bind launch authorization to the exact validated application identity and launch parameters.
- Audit registration changes, launch decisions, lifecycle transitions, and failures without logging secrets.
- Add D-Bus integration tests and live session-broker tests.
- Preserve Phase 3 outstanding gates and report them independently.

## Implementation sequence

| Step | Deliverable | Exit criteria |
|---|---|---|
| 4.1 | Runtime contracts and architecture | Typed API, ownership boundaries, state machine, and invariants reviewed |
| 4.2 | Application metadata and registry | Validation, duplicate handling, bounds, and unit tests |
| 4.3 | Runtime coordinator | Registry-backed launch orchestration with no privileged direct-launch fallback |
| 4.4 | Lifecycle tracking | Race-safe process identity and deterministic state transitions |
| 4.5 | Isolation profiles | Enforced limits and fail-closed behavior with integration tests |
| 4.6 | Security and integration | Authorization/audit coverage, broker integration, end-to-end tests, docs updated |

## Out of scope until separately designed
- A custom package manager or package format.
- An application store or remote catalogue.
- A general-purpose container runtime.
- Claiming full sandboxing from desktop-entry validation, process tracking, or systemd grouping alone.
- Replacing the existing session broker or weakening its logind checks.

## Phase 4 completion gates

Phase 4 is complete only when:
- Every application launch path is routed through the correct unprivileged execution boundary.
- Registry and metadata validation resist malformed, oversized, ambiguous, and unsafe inputs.
- Runtime state transitions are race-safe and tested, including rapid exit and PID reuse cases.
- Authorization and audit records cover all externally reachable launch and lifecycle operations.
- Isolation profiles are actually enforced and fail closed when unavailable.
- Unit, integration, and clean-install tests pass.
- Documentation accurately describes implemented guarantees and remaining limitations.

## Current implementation notes

- Runtime contracts, bounded registry, application catalog, execution-coordinator foundation, procfs incarnation monitoring, and pidfd-based termination controller have been added on the Phase 4 branch. Lifecycle reconciliation performs at most 256 procfs inspections per pass and advances a round-robin cursor so large registries are covered over successive passes. The execution coordinator reclaims the oldest terminal record at capacity, never evicts active executions, and rejects new work if all 10,000 retained records are active.
- Isolation profile validation and an enforcement interface are defined. The per-session broker now requires a fixed root-owned `smithos-app-exec-guard` before spawning an application. That helper sets `PR_SET_NO_NEW_PRIVS`, an 8 GiB `RLIMIT_AS`, a 1 GiB `RLIMIT_FSIZE`, and disables core dumps before `execve`; the broker refuses to dispatch if the helper is missing or has unsafe ownership/mode. These are per-process rlimits, not cgroup CPU quotas or aggregate process-tree limits. They do not provide namespaces, seccomp, or private temporary storage. The production approved-launch executor still fails closed before broker dispatch while the profile-aware enforcement path and its integration tests are incomplete. `Restricted` profiles remain unsupported.
- The legacy Application Manager termination endpoint accepts only a PID, so its implementation now returns `ENOTSUP` instead of signaling a potentially reused PID.
- The legacy context-free `ApplicationManager::launchApplication(id)` path now also returns `ENOTSUP` unconditionally. It no longer forks/execs directly when the daemon runs unprivileged; only the verified per-session broker executor can launch a graphical application. The public legacy D-Bus method therefore remains fail-closed until the policy-aware runtime coordinator is wired into production. The runtime pidfd controller requires a tracked PID + kernel start-time incarnation, but is not yet wired into that D-Bus endpoint.
- The lower-level `system::ApplicationCapability` also had independent `fork`/`execvp` and PID-only `kill` implementations. Both are now disabled with `ENOTSUP`; a unit regression verifies that the legacy low-level launch and termination APIs fail closed. This closes the second direct execution/signaling path rather than relying only on the manager wrapper.
- The generic `system::ProcessCapability` exposed another independent direct `fork`/`execvp` and PID-only signaling surface. Its process-creation, terminate, and kill methods now return `ENOTSUP`; read-only process inspection remains available. A regression test verifies all three controls fail closed. This is a deliberate compatibility break until a caller-context-aware, incarnation-safe execution API replaces them.
- The separate `ProcessManager` implementation also retained a generic `fork`/`execvp` path for non-root daemons and PID-only termination through pidfd. Its approved-operation executors now fail closed with `ENOTSUP` rather than treating approval of a generic command/PID as a safe execution identity. Read-only process inspection remains available; runtime-tracked incarnation termination is still not connected to the D-Bus API.
- The production `application.launch` approval executor now fails closed before session-broker dispatch because no per-session isolation enforcer is configured. The denial is written through the existing launch audit path. An approved request therefore cannot accidentally launch an unsandboxed application; launch remains unavailable until a real enforcer is composed and tested.
- The coordinator now retains the daemon-verified requester UID and validates each trusted launch receipt against the live PID owner and exact kernel start-time before publishing `Running`. Unit regressions cover valid receipts, stale process incarnations, and malformed receipt shapes; these tests are committed but have not yet been run locally.
- Production approval-to-broker completion wiring and full audit correlation remain outstanding; the coordinator currently uses an injected launcher abstraction. The typed result executor exists, but the production backend composition does not yet provide an adapter or connect approval completion to the coordinator.
- If the post-commit decision observer fails, `ApprovalService` now returns an explicit service error stating that the approval decision was already committed and only runtime notification failed. This avoids falsely implying rollback or encouraging an invalid decision retry.
- `ApprovalService` now accepts an optional trusted decision observer and invokes it only after `ApprovalBroker` successfully commits an approve/deny decision. This provides a controlled integration seam for correlating denied approvals with pending runtime records; an approval decision is explicitly not treated as proof that execution occurred. The production composition has not yet supplied the observer, and expiry notification remains outstanding.
- A runtime `ApplicationExecutionApprovalObserver` adapter translates committed approval denials and expiry events into `Failed` transitions for the matching pending execution. Approval grants remain non-executing events. The adapter is compiled into `smithos_runtime`. Its callbacks use weak shared state, serialize against observer teardown, and return an explicit service error after teardown. The referenced coordinator must outlive the observer; production composition must enforce that ownership order and still needs to configure both SecurityRuntime observer hooks.
- Regression coverage for the approval observer verifies denial, approval-no-op, unrelated approval IDs, expiry, and callback invocation after observer destruction. These tests are committed but have not yet been run locally.
- The coordinator can now resolve an execution by its opaque approval request ID. Lookup is bounded by the 10,000-record registry, rejects empty/oversized IDs, and fails closed if an ID is unexpectedly associated with multiple records. This is a correlation primitive for the pending approval-completion adapter; it does not itself execute approvals or apply launch receipts.
- A still-pending launch can also be marked `Failed` by its exact approval request ID when that approval is denied, expires, or cannot be executed. The transition is atomic, rejects ambiguous/missing IDs, and cannot overwrite an execution that has already advanced to `Running`. Approval-service event wiring is still outstanding.

Phase 4 remains in progress. These foundations do not imply that the completion gates below have passed.
