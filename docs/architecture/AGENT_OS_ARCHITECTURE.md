# Agent OS Architecture and Service Contracts

- **Document:** SMITHOS-AGENTOS-001
- **Version:** 0.1.0
- **Status:** Proposed architecture baseline
- **Scope:** Local user-space agent runtime and its system trust boundaries

## 1. Purpose

Agent OS is the governed execution environment for AI agents on SmithOS. It provides common operating capabilities for agent identity, lifecycle, context, memory, storage, tools, policy enforcement, and observability.

Agent OS is not an LLM, desktop shell, or replacement kernel. It is initially a set of isolated user-space services and libraries. It must remain operational when cloud services or model providers are unavailable, and the base operating system must remain usable when Agent OS itself is stopped.

Agent Smith is a primary client of Agent OS, not its security authority. Other approved agents and applications may use the same contracts.

## 2. Design principles

1. **Local authority:** authorization and policy enforcement for local resources happen on the device.
2. **Least privilege:** every agent receives a distinct identity and narrowly scoped, time-bounded capabilities.
3. **Deterministic enforcement:** security decisions are made by policy code, not generated model text.
4. **Typed operations:** callers submit structured requests against versioned schemas; free-form shell strings are not privileged API calls.
5. **Isolation:** agent workloads, tool adapters, credentials, and customer tenants are separated.
6. **Explicit consent:** actions with material user impact require an approval policy and an attributable approval record.
7. **Fail safely:** uncertainty, policy-service failure, expired grants, or invalid requests must not silently expand privilege.
8. **Provider independence:** model selection and inference location are outside the trusted authorization boundary.
9. **Auditability:** security-relevant decisions and actions produce correlated, attributable records.
10. **Graceful degradation:** loss of inference or management connectivity must not disable core OS functions.

## 3. Logical service architecture

The following services are logical ownership boundaries. The first implementation may combine low-risk services in fewer processes, but must preserve their APIs and privilege separation. Privileged components must not be merged into an agent process for convenience.

| Service | Owns | Must not own |
|---|---|---|
| Scheduler | Agent registration, lifecycle, queues, concurrency, quotas, cancellation and workload isolation requests | Policy authoring, model reasoning, unrestricted host execution |
| Context | Scoped task context, source provenance, context budgets, redaction and context assembly | Long-term retention decisions or access grants |
| Memory | Governed memory records, retrieval, classification, retention and deletion workflows | Tool execution or authorization policy |
| Storage | Agent-owned artifacts, task state, checkpoints, quotas and recovery metadata | Arbitrary host filesystem access |
| Tools | Tool catalog, typed input/output schemas, adapter lifecycle, execution dispatch and result validation | Deciding whether an agent is authorized to invoke a tool |
| Access | Agent and workload identity, authentication, authorization grants, credential brokering and revocation | Model-generated policy or user approval UX |
| Governance | Deterministic policy evaluation, risk classification, approval requirements, policy versioning and decision records | Executing the requested operation |
| Observability | Metrics, traces, structured logs, audit-event collection and operational health | Changing authorization outcomes or suppressing audit records |

### 3.1 Scheduler

The Scheduler accepts task lifecycle requests from authenticated clients. It assigns a workload identity, enforces concurrency and resource quotas, starts the workload in an approved isolation profile, and supports cancellation and timeout.

A task has a stable task identifier and explicit states: `accepted`, `queued`, `running`, `awaiting_approval`, `succeeded`, `failed`, `cancelled`, or `expired`. State transitions are validated and recorded. A client cannot mark its own task successful or bypass an approval state.

### 3.2 Context and Memory

Context is short-lived task material assembled for a specific operation. Memory is durable, governed information retained across tasks. A context item must carry provenance and a sensitivity label. Retrieved memory is untrusted input: it can inform reasoning but cannot grant permissions or override policy.

Memory operations must support ownership, tenant scope, retention class, deletion, and export policy. Retrieval must enforce the caller's access scope before returning content. Context assembly must apply data-minimization and token/resource budgets.

### 3.3 Storage

Storage exposes logical namespaces for task state, agent state, and artifacts. It does not expose unrestricted host paths. Every object is associated with an owner, tenant (where applicable), classification, retention rule, and integrity metadata. Checkpoints are data, not executable authority; restoring one must not restore expired credentials or revoked capabilities.

### 3.4 Tools

A tool is a registered operation with a stable identifier, version, typed request schema, typed result schema, declared effects, required capability set, execution profile, timeout, and resource limits.

Tool adapters execute in a constrained environment. A tool result is untrusted until validated. Tool registration and updates require trusted administrative authorization and provenance. There is no general-purpose privileged `run_shell` tool in the Agent OS contract. If a product later exposes command execution, it must be a separately reviewed capability with a narrow command model, sandbox, approval rules, and audit requirements.

### 3.5 Access and Governance

Access answers: **who is calling, and what capabilities have been granted?** Governance answers: **is this specific action allowed under the active policy, and is approval required?**

These are separate checks. A valid identity does not imply permission for every action. A policy allow decision does not manufacture an identity or capability that the caller lacks.

Capabilities must be explicit, scoped to resource and operation, bound to a workload, time-limited, and revocable. Secrets are never returned to model context. Where a tool needs a credential, a broker supplies it directly to the adapter for the minimum duration and scope.

## 4. Trust boundaries

### 4.1 Untrusted inputs

Treat the following as untrusted:
- model output, prompts, plans, and generated code;
- user-provided files, messages, and instructions;
- web pages, tool output, retrieved documents, and memory content;
- agent-supplied tool arguments and claimed identities;
- restored task state and external events.

No untrusted content can change policy, create capabilities, approve an action, or select a more privileged execution profile.

### 4.2 Privilege domains

At minimum, distinguish:
1. **Agent client domain:** Agent Smith and other clients; no host privilege.
2. **Workload domain:** isolated task and tool execution; resource-limited and disposable where possible.
3. **Agent OS service domain:** individual service identities with narrowly scoped data and IPC permissions.
4. **System authority domain:** a small, separately hardened broker for the limited operations that genuinely require host privilege.
5. **Management domain:** remote administration and fleet services, unable to bypass local authorization.

The system authority domain must expose typed, allowlisted operations rather than arbitrary command execution. It must authenticate the local peer, validate the complete request, check capability and policy, and emit an audit event before and after the operation as appropriate.

### 4.3 Local and remote boundary

Local policy enforcement is authoritative for local device operations. Remote management may distribute signed policy and configuration through an authenticated channel, but a management-plane outage must not erase the last valid local policy or grant new local authority.

Remote services must not receive a general-purpose endpoint for invoking local tools. Remote requests enter through the same local identity, policy, approval, and audit path as local requests.

## 5. Canonical action lifecycle

Every operation with effects follows this sequence:

1. **Authenticate:** resolve the caller and workload identity.
2. **Authorize:** verify the caller has the required capability for the target resource and operation.
3. **Normalize:** validate and canonicalize the typed request; reject unknown fields and ambiguous targets.
4. **Evaluate policy:** compute risk and policy outcome using deterministic rules and the active policy version.
5. **Obtain approval:** when required, bind an approval to the exact action digest, requester, target, expiry, and policy context. Any material request change invalidates the approval.
6. **Prepare execution:** issue a short-lived execution grant limited to this operation and workload.
7. **Execute:** run through the approved adapter or system broker under resource and time limits.
8. **Validate result:** check the result schema, status, size, and integrity; treat returned content as untrusted.
9. **Record:** emit correlated decision, approval, execution, and outcome events.
10. **Return:** provide the client a typed result and an audit correlation identifier.

For a denied or indeterminate decision, the operation does not execute. If Governance or Access is unavailable, privileged and externally consequential actions fail closed. A separately documented low-risk local operation may use a cached policy only if that policy is signed, current under its defined validity window, and explicitly permits offline evaluation.

## 6. API contract conventions

The transport is deliberately not selected in this document. Local IPC candidates include Unix-domain sockets with operating-system peer credential checks; a future ADR must choose the transport, serialization format, service supervision model, and compatibility rules.

Regardless of transport, APIs must follow these conventions:

- Version every public service contract (for example, `agentos.tools.v1`).
- Use typed request and response schemas with strict validation and bounded payload sizes.
- Include request ID, task ID where applicable, caller/workload identity, deadline, and trace context.
- Make mutating operations idempotent where possible; otherwise require an idempotency key.
- Define timeout, cancellation, retry, and error semantics.
- Reject unknown privileged fields and fail closed on schema mismatch.
- Never accept a client-supplied identity as proof of identity; derive identity from the authenticated IPC/session context.
- Keep secrets out of logs, traces, prompts, and ordinary API responses.
- Maintain backward compatibility within a major contract version or publish an explicit migration path.

### 6.1 Minimum operation families

| Contract | Representative operations |
|---|---|
| Scheduler | `CreateTask`, `GetTask`, `CancelTask`, `ListWorkloads` |
| Context | `AssembleContext`, `GetContextManifest`, `ReleaseContext` |
| Memory | `StoreMemory`, `SearchMemory`, `GetMemory`, `DeleteMemory` |
| Storage | `PutArtifact`, `GetArtifact`, `ListArtifacts`, `CreateCheckpoint`, `RestoreCheckpoint` |
| Tools | `ListTools`, `DescribeTool`, `InvokeTool`, `GetInvocation`, `CancelInvocation` |
| Access | `ResolveIdentity`, `CheckCapability`, `IssueExecutionGrant`, `RevokeGrant` |
| Governance | `EvaluateAction`, `RequestApproval`, `RecordApproval`, `GetDecision` |
| Observability | `SubmitEvent`, `GetTrace`, `QueryAudit`, `GetHealth` |

These names define operation families, not a committed wire schema.

### 6.2 Common action envelope

A privileged action request must carry, at minimum:

| Field | Meaning |
|---|---|
| `request_id` | Unique identifier for this request |
| `task_id` | Agent OS task associated with the request |
| `target` | Canonical resource identifier |
| `operation` | Registered operation identifier and version |
| `arguments` | Typed, schema-validated arguments |
| `deadline` | Absolute expiry for the request |
| `idempotency_key` | Stable key for safe retry where supported |
| `trace_context` | Correlation context for observability |

Caller identity, tenant, workload identity, and granted capabilities are derived from the authenticated session and trusted service state, not trusted from these fields.

## 7. Audit and observability requirements

Security-relevant records must include the event ID, timestamp, device identity, tenant where applicable, caller and workload identity, task/request IDs, action target, policy version, decision, approval reference, execution result, and correlation/trace IDs.

Audit records must be access-controlled, retained according to an explicit policy, and protected against silent modification or deletion. The storage format, tamper-evidence mechanism, retention controls, and export format require a dedicated ADR. Operational logs must not be treated as a substitute for security audit records.

## 8. Availability and failure behavior

| Failure | Required behavior |
|---|---|
| Model provider unavailable | Existing OS and non-AI services continue; new AI tasks may queue or fail clearly |
| Cloud management unavailable | Local policy and local administration continue within cached policy limits |
| Governance unavailable | No new privileged or consequential action is executed |
| Access unavailable | No new identity or execution grant is issued |
| Tool adapter crashes | Isolate failure to the invocation; record outcome; do not widen permissions |
| Storage unavailable | Fail affected persistence operations; do not silently move data to an unapproved store |
| Audit pipeline degraded | Apply bounded local buffering; privileged actions stop if required audit durability cannot be guaranteed |
| Agent OS stopped | Core SmithOS remains bootable and usable without agent functionality |

## 9. Deployment topology

### Device plane
Runs local Agent OS services, local policy enforcement, workload isolation, approved tool adapters, and local audit buffering. It is authoritative for device-local actions.

### Management plane
Optionally provides fleet enrollment, signed policy/configuration distribution, inventory, reporting, and update orchestration. It must not become a mandatory dependency for basic local operation.

### Model plane
May be local, customer-hosted, or cloud-provided. Model gateways are replaceable clients of Agent Smith and are not trusted policy authorities.

## 10. Implementation sequence

1. Define contract schemas and common identity/action/event types.
2. Implement a minimal local Access and Governance path with deny-by-default tests.
3. Implement a Scheduler prototype that launches an isolated, unprivileged workload.
4. Add the Tools registry and one non-privileged demonstration adapter.
5. Add Storage and Context with ownership and quota enforcement.
6. Add Memory only after classification, retention, deletion, and tenant-isolation semantics are testable.
7. Add Observability and audit durability before enabling consequential tools.
8. Integrate Agent Smith as a client and verify that it cannot bypass the same policy path.

Do not add Agent OS services to the bootstrap ISO until the base image build and boot tests pass and the service packaging, privilege model, and recovery behavior have been reviewed.

## 11. Open architecture decisions

The following require separate ADRs before implementation:
- Local IPC transport, serialization, schema registry, and compatibility policy.
- Workload isolation technology and threat model.
- System authority broker design and exact privileged operation catalogue.
- Identity format, local trust root, credential storage, and key rotation.
- Policy language, policy distribution, signing, offline validity, and conflict resolution.
- Approval UX, administrator delegation, and emergency break-glass workflow.
- Memory backend, encryption, classification, retention, deletion, and tenant isolation.
- Artifact storage and checkpoint integrity.
- Audit tamper-evidence, retention, export, and back-pressure policy.
- Service supervision, upgrades, rollback, and degraded-mode behavior.

## 12. Acceptance criteria for the first implementation

- An agent cannot obtain host privilege by changing model output, task context, or tool arguments.
- Every tool invocation is authenticated, schema-validated, capability-checked, policy-evaluated, and attributable.
- Expired or revoked grants cannot be reused.
- Approval is bound to the exact action and cannot be replayed for a modified request.
- A failed Access or Governance check cannot fall through to execution.
- One workload cannot read another workload's private artifacts or memory without an explicit grant.
- Agent OS failure does not prevent SmithOS Core from booting or providing basic OS functionality.
- The local device plane continues enforcing valid policy during management-plane disconnection.
- Security tests cover spoofed identity, malformed schemas, replay, timeout, cancellation, policy outage, and cross-tenant access.

## 13. Non-goals

- Custom kernel or kernel scheduler.
- Direct model access to root, systemd, package management, or arbitrary host files.
- A single monolithic daemon with unrestricted access to every service's data.
- A required cloud control plane for local agent execution.
- A specific IPC framework, database, model provider, or sandbox implementation before the corresponding ADR.
