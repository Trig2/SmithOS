# SmithOS Identity and Authentication Architecture

## Purpose

This document defines the shared identity boundary for SmithOS clients and services. The normative decision baseline is ADR-0003.

## Identity flow

1. A user selects sign-in in a SmithOS client.
2. The client starts OIDC Authorization Code with PKCE through the system browser or an approved browser-based flow.
3. The configured identity provider authenticates the user and returns the authorization response to the registered redirect endpoint.
4. The client or web BFF completes the code exchange and validates the OIDC response using a maintained protocol library.
5. The client establishes a session using platform-appropriate protected storage or a secure BFF cookie.
6. The client calls a SmithOS API. The API validates the session/token and derives the authenticated principal and tenant from trusted claims and server-side mappings.
7. The service authorizes the requested operation against resource, policy, delegation, and approval context.
8. Agent OS Access and Governance enforce the decision; trusted services emit security audit events.

## Trust boundaries

| Component | Trust classification | May do | Must not do |
|---|---|---|---|
| Linux/Windows/macOS/Android client | Untrusted public client | Initiate login, hold a protected user session, request operations | Assert authoritative identity or policy decisions |
| Web browser | Untrusted public client | Hold a protected BFF session cookie, render authorized data | Store privileged long-lived tokens or enforce access control |
| Identity provider | Authentication authority | Authenticate users and issue signed identity assertions | Decide SmithOS resource authorization unless explicitly integrated as a policy source |
| SmithOS API gateway/service | Trusted enforcement point | Validate credentials, derive principal, enforce API authorization | Trust client-supplied identity fields |
| Agent Smith | Application/orchestrator | Submit user-intended tasks and coordinate responses | Mint credentials, approve itself, or bypass Agent OS policy |
| Agent OS Access/Governance | Trusted policy enforcement | Authenticate workloads, evaluate authorization and approvals | Delegate decisions to model output |
| Agent/tool workload | Isolated, scoped workload | Execute only granted operations | Reuse human refresh tokens or expand its own grant |
| Enterprise management plane | Administrative control plane | Distribute policy and manage enrolled devices | Become the sole local enforcement dependency |

## Authentication is not authorization

A valid login proves control of an authenticated account/session. It does not imply permission to access every tenant, device, file, tool, or operation. Every service must authorize each request and enforce tenant isolation at the data boundary.

## Delegated agent action

An agent task records the authenticated human principal and the distinct agent/workload identity. A trusted service creates a bounded delegation with action/resource scope and expiry. Approval, when required, binds to the normalized action and target. Tool runners receive only the minimum short-lived grant needed for the operation.

## Platform-specific session handling

- Linux: use OS-protected credential storage; do not create plaintext token files.
- Windows: use OS-protected credential storage.
- macOS: use Keychain.
- Android: use Android Keystore-backed protection where applicable.
- Web: prefer BFF with Secure, HttpOnly, SameSite cookies and server-side token storage. Protect state-changing requests against CSRF.

No client embeds a confidential client secret. No browser bundle includes signing keys, refresh tokens, or broad service credentials.

## Operational controls

The identity integration must support issuer configuration, signing-key rotation, session expiry, logout, revocation, account disablement, device/session inventory, and audit. Offline behaviour must be bounded by an explicit policy freshness and credential expiry model.

## Related documents

- [ADR-0003: Identity and Authentication Architecture](../adr/0003-identity-authentication.md)
- [Client API contracts v1](../contracts/client/v1/README.md)
- [Agent OS architecture](AGENT_OS_ARCHITECTURE.md)
