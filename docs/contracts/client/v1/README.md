# SmithOS Cross-Platform Client Contracts — v1

- **Document:** SMITHOS-CLIENT-CONTRACT-001
- **Version:** 0.1.0
- **Status:** Proposed contract baseline
- **Scope:** Client-to-service contracts shared by Linux, Windows, macOS, Android, and web

## 1. Purpose

These contracts define the common boundary between SmithOS clients and trusted SmithOS services. They are designed so that each client can present the same core task experience without receiving authority merely because it is an official application.

The initial contract set defines capability discovery, task submission, and task status. It does not select HTTP, WebSocket, gRPC, or local IPC. Transport binding, authentication protocol, streaming, and error envelope are separate decisions.

## 2. Trust model

- Every request is authenticated by the receiving service.
- Caller identity, tenant, roles, workload identity, and capabilities come from the authenticated session and trusted server-side state. Clients must not submit these as authoritative claims.
- The client is untrusted, including first-party clients and the browser application.
- Capability discovery is descriptive, not an authorization grant. A capability listed as available can still be denied for a particular resource, action, policy version, or context.
- The server revalidates every task and every consequential operation at execution time.
- Model output, client state, cached capability data, and task event payloads are untrusted input.
- No access token, refresh token, API secret, or privileged credential may be embedded in a distributable client bundle.

## 3. Contract set

| Contract | Purpose |
|---|---|
| `capability-catalog.schema.json` | Describes capabilities currently exposed to an authenticated client |
| `task-create.schema.json` | Validates a request to create an Agent Smith task |
| `task-status.schema.json` | Defines the canonical task status representation |

All schemas use JSON Schema Draft 2020-12. Unknown fields are rejected. Implementations must enforce payload-size, nesting-depth, string-length, and rate limits beyond schema validation.

## 4. Capability discovery

Clients fetch a capability catalog after authentication and when notified that the catalog version has changed. Each capability has a stable identifier, version, availability state, and optional client-facing metadata.

Availability states:
- `available`: may be offered to the user; invocation still requires authorization.
- `restricted`: requires additional context, approval, or an administrator-controlled setting.
- `unavailable`: not currently supported or enabled in this deployment.

The catalog may vary by tenant, deployment, client platform, application version, user entitlement, and policy. Do not infer that an unavailable capability is permanently unsupported. Do not expose sensitive policy rules or internal resource identifiers through discovery.

A client may cache the catalog only for the server-provided validity window. Cached discovery never authorizes an operation.

## 5. Task submission

A task request contains a user-intended task description, optional bounded context references, client platform metadata, and an idempotency key. It does not contain trusted identity, tenant, role, policy decision, approval, or execution-grant fields.

The server resolves the authenticated principal, validates references against access policy, classifies risk, and determines whether clarification or approval is needed. A successful submission returns a task identifier and initial state; it does not imply that the requested action has been approved or executed.

## 6. Task state

Canonical states:
- `accepted`
- `queued`
- `running`
- `awaiting_approval`
- `succeeded`
- `failed`
- `cancelled`
- `expired`

Terminal states are `succeeded`, `failed`, `cancelled`, and `expired`. Clients must tolerate out-of-order notifications and refresh the canonical task resource when event sequence gaps are detected. A client cannot set task state.

## 7. Cross-platform requirements

- Linux, Windows, macOS, Android, and web clients use the same semantic task and capability contracts.
- Platform-specific features are expressed through capability identifiers and metadata, not divergent task semantics.
- The server may return a capability as unavailable on a given platform or client version.
- Client UI must not display a control as executable solely because it exists in local code.
- Native clients store credentials only in platform-appropriate secure storage. Web clients use secure, server-managed session patterns and must not persist long-lived privileged tokens in local storage.
- Offline clients may display cached, clearly marked stale data, but cannot treat it as fresh authorization or execute consequential actions offline unless a separately specified local trusted runtime permits it.

## 8. Error and retry semantics

Transport-level error envelopes are not yet standardized. Implementations must distinguish authentication failure, authorization denial, validation failure, rate limiting, conflict/idempotency mismatch, transient service failure, and unavailable capability. Never turn an authorization denial into an automatic retry with broader permissions.

Task creation retries must reuse the same idempotency key and identical request body. Reusing a key with a different body must be rejected. Clients must use bounded exponential backoff for transient failures and honor server retry hints.

## 9. Compatibility

- Contract major version is part of the route or negotiated API version.
- Additive changes within v1 must remain backward compatible and must not make previously optional fields mandatory.
- Breaking changes require a new major version and a published migration window.
- Clients must ignore unknown response metadata fields but reject unknown request fields where the schema requires strict validation.
- Server and client compatibility ranges must be published for every release.

## 10. Security acceptance criteria

- Spoofed client-supplied identity and role fields are rejected.
- Capability catalog data cannot be replayed as an authorization grant.
- Every task is bound to the authenticated principal and tenant on the server.
- Idempotency keys cannot be reused with altered payloads.
- Task status and event sequence are generated by trusted services.
- A client cannot force a task into an approved or terminal state.
- Platform-specific capabilities are checked again at invocation time.
- Sensitive task context is not returned to clients that lack access.

## 11. Open decisions

Separate ADRs are required for transport, authentication/OIDC or device authorization flow, token refresh and revocation, streaming/event delivery, pagination, error envelope, localization, and offline synchronization. These schemas do not prescribe those choices.
