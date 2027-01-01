# ADR-0004: Agent Workload Identity and Delegated Authority

- **Status:** Proposed
- **Date:** 2027-01-01
- **Depends on:** ADR-0003, Agent OS architecture

## Context

Agent Smith coordinates tasks for authenticated users. Agent OS executes operations through isolated workloads and tools. Reusing a human access or refresh token inside an agent would collapse the human, orchestrator, and execution trust boundaries. A workload must be independently identifiable, and user authority must be delegated explicitly and narrowly.

## Decision

### 1. Separate principals

Represent at least three distinct identities:
- **Human principal:** authenticated user who initiated or approved a task.
- **Agent/workload principal:** independently authenticated Agent Smith instance, Agent OS service, or isolated tool runner.
- **Service principal:** trusted Agent OS infrastructure component.

Never represent an agent as the human user. Audit records preserve both the initiating human and the executing workload where delegation applies.

### 2. Workload identity

Agent OS issues or validates workload identity only after trusted workload enrollment/bootstrap. An identity is bound to a workload ID, tenant, workload type, runtime instance, issuer, audience, and bounded validity period. Credentials are short-lived and renewable through authenticated workload channels. Workload identity does not itself grant access to user resources.

The bootstrap mechanism and credential technology are deferred. Candidate approaches include local OS peer credentials for same-device IPC and short-lived certificates or equivalent workload credentials for remote service communication. No static shared secret is embedded in images, source, or agent prompts.

### 3. Delegation grant

A trusted Agent OS service creates a delegation grant only after:
1. authenticating the human principal and workload principal independently;
2. verifying that the workload is enrolled and belongs to the expected tenant;
3. resolving the task and requested operations;
4. normalizing actions and resource targets;
5. evaluating deterministic Access and Governance policy;
6. obtaining explicit approval where policy requires it.

A grant binds:
- unique delegation ID;
- issuer and audience;
- human subject and workload subject;
- tenant and task;
- explicit allowed action/resource pairs;
- optional constraints (such as maximum operation count or data classification);
- policy version and approval reference;
- issue and expiry times;
- revocation status maintained by the trusted authority.

A grant is not a bearer capability that can be copied to arbitrary workloads. It must be bound to the authenticated workload and validated against authoritative server-side state. A grant must be short-lived, revocable, non-transferable, and limited to the smallest useful scope.

### 4. Execution-time enforcement

Every tool or system operation is checked at execution time. The executor verifies the authenticated workload, delegation status, tenant, audience, expiry, requested action, resource, constraints, and current policy. It rejects privilege expansion, stale/revoked grants, replayed one-time approvals, and mismatched workload identities.

The model cannot mint, modify, renew, or revoke grants. Text in a conversation is not approval. The approval service binds consent to a normalized action digest, resource, delegation context, and expiry. Any material change to the action or target invalidates the approval and requires reevaluation.

### 5. Revocation and lifecycle

Revocation is authoritative server-side state, not merely a client-side token deletion. Revoke grants on task cancellation, user logout where policy requires, workload compromise, tenant disablement, principal disablement, policy invalidation, or administrator action. Define propagation bounds and offline behavior before production. Executors fail closed when they cannot establish the validity required by the operation's risk class.

### 6. Audit

For every grant and execution decision, record:
- human principal (when delegated);
- workload/service principal and runtime instance;
- tenant, task, delegation and request identifiers;
- requested and normalized action/resource;
- policy version and decision;
- approval reference and action digest where applicable;
- grant issuance, expiry, revocation and execution outcome;
- reason code and trace context.

Never log raw credentials, private keys, bearer tokens, or unredacted secrets.

## Consequences

- A compromised agent cannot automatically inherit the user's full authority.
- Every execution requires explicit scope checks and trusted server-side grant state.
- Workload enrollment, credential rotation, revocation, and audit become core Agent OS services.
- Some offline operations may be unavailable when grant freshness or revocation cannot be verified; risk-based offline policy must be explicit.

## Deferred decisions

- Workload bootstrap and attestation.
- Local IPC authentication mechanism and remote workload credential format.
- Grant storage, signing, encryption, and key rotation.
- Maximum grant lifetime and revocation propagation SLO.
- Policy language and scope vocabulary.
- Approval UX and action-digest canonicalization.
- Offline execution rules by operation risk class.

## Acceptance criteria

1. Human and workload identities are distinct in every delegated audit record.
2. A workload cannot use a grant issued to a different workload or tenant.
3. A grant cannot authorize an action/resource pair outside its explicit scope.
4. Expired, revoked, malformed, wrong-audience, and replayed grants are rejected.
5. A task or action change invalidates prior approval where the normalized action digest changes.
6. User-supplied identity, role, tenant, policy, and approval fields are ignored or rejected.
7. No model or tool receives a human refresh token or workload bootstrap secret.
8. Revocation and offline failure behavior are tested and documented.
