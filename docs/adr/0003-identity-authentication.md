# ADR-0003: Identity and Authentication Architecture

- **Status:** Accepted (initial OIDC integration; production deployment gates remain open)
- **Date:** 2027-01-01
- **Decision owners:** SmithOS architecture and security
- **Scope:** SmithOS Linux, Windows, macOS, Android, web, Agent OS services, and enterprise management

## Context

SmithOS has five product surfaces and supports on-premises, cloud-managed, and hybrid deployments. Users need a consistent identity and access model across clients, while each host platform has different credential storage, application lifecycle, and permission boundaries.

The identity system must not make a browser, desktop client, mobile application, model, or Agent Smith instance an authority. Authentication establishes who is making a request; authorization independently decides what that principal may do, against which resource, under which policy and context.

## Decision

Adopt a standards-based, provider-independent identity architecture with these boundaries:

1. **Identity provider (IdP):** An external or customer-operated OpenID Connect (OIDC) provider authenticates human users. SmithOS integrates with enterprise identity providers rather than requiring customers to replace their identity infrastructure. A built-in identity provider is not part of the initial scope.
2. **Client authentication:** Use OIDC Authorization Code flow with PKCE for interactive clients. Native applications use the system browser and registered redirect mechanisms; they must not collect enterprise passwords directly. The web application uses a backend-for-frontend (BFF) session pattern where practical.
3. **API access:** Clients call SmithOS APIs using short-lived, audience-restricted access tokens or a server-managed session. Tokens are validated by the receiving service for issuer, audience, signature, expiry, not-before, and required scopes/claims. A valid token is not itself authorization to perform every operation.
4. **Authorization:** Services derive principal, tenant, roles, groups, device posture, and entitlements from validated identity context and trusted server-side sources. Agent OS Access and Governance enforce authorization and policy at the operation boundary. Client-supplied role, tenant, principal, approval, or policy-decision fields are never authoritative.
5. **Workload identity:** Agent OS services, tool runners, connectors, and management components use distinct workload identities with narrowly scoped permissions and short-lived credentials. Human user tokens must not be repurposed as service credentials. The precise workload identity technology is deferred to a separate ADR.
6. **Local operating-system identity:** SmithOS Linux login and local administrative authorization remain distinct from cloud identity. Federation may connect identities, but cloud login must not silently grant local root or system-administrator privileges.
7. **Session lifecycle:** Support expiry, logout, revocation, refresh-token rotation or equivalent session renewal, device/session inventory, and administrator-initiated session termination. Revocation and policy changes must have bounded propagation times, specified before production.
8. **Provider independence:** OIDC is the federation interface; SmithOS must not depend on provider-specific proprietary claims or APIs for core authentication. Provider-specific mapping is isolated in adapters and configuration.

## Client requirements

| Client | Interactive authentication | Credential/session handling |
|---|---|---|
| Linux desktop | OIDC Authorization Code + PKCE using system browser | OS-protected credential storage; no plaintext token files |
| Windows desktop | OIDC Authorization Code + PKCE using system browser | Windows-protected credential storage |
| macOS desktop | OIDC Authorization Code + PKCE using system browser | Keychain |
| Android | OIDC Authorization Code + PKCE using system browser or approved platform browser tab | Android Keystore-backed protection where applicable; no embedded client secret |
| Web | OIDC via BFF where practical | Secure, HttpOnly, SameSite cookies; server-side token storage; avoid long-lived tokens in localStorage |

The exact native framework and secure-storage implementation are platform ADRs. Public native clients are not provisioned with client secrets because secrets embedded in distributed applications cannot be kept confidential.

## Authorization model

Use role-based access control (RBAC) for coarse administrative roles and attribute/resource-based checks (ABAC/ReBAC where justified) for contextual decisions. Do not create a universal permission from a UI role.

Every protected operation must evaluate:
- authenticated subject and tenant;
- requested action and target resource;
- resource ownership and tenant boundary;
- granted scopes/entitlements;
- device or workload identity where relevant;
- current deterministic policy;
- approval state for actions requiring approval;
- risk, freshness, and request context.

Authorization is deny-by-default. Services must re-check authorization at execution time, not rely on a prior client-side check or stale capability catalog.

## Agent and model boundaries

- Agent Smith is a client/orchestrator, not an identity provider or policy authority.
- Model output cannot authenticate a user, assert a role, approve an operation, or mint a credential.
- An agent workload has its own identity and may act only within an explicitly delegated, bounded authority.
- Delegation records the originating principal, agent/workload identity, allowed actions/resources, expiry, and correlation identifiers.
- Tool execution uses scoped, short-lived grants where supported; broad user refresh tokens are never passed to tools or models.
- Human approval is captured by a trusted service and bound to a specific action digest, target, policy context, and expiry. Approval cannot be inferred from chat text or a model response.

## Deployment requirements

- **On-premises:** Customer-controlled OIDC issuer and keys; SmithOS services validate configured issuers and rotate trusted keys safely.
- **Cloud-managed:** SmithOS control plane federates with customer identity; tenant boundaries are enforced in every service.
- **Hybrid:** Local services can validate cached trust material and apply locally available policy during management-plane outages. Offline authentication and revocation semantics must be explicit; no indefinite acceptance of stale credentials.

Secrets, signing keys, token signing, and encryption keys must use a managed secret/key service appropriate to the deployment. Private keys must not be committed to source control or baked into client binaries or generic images.

## Security requirements

- TLS for remote connections; service-to-service authentication and authorization for internal APIs.
- Strict issuer and audience validation; no wildcard audiences.
- Short access-token lifetimes; explicit refresh/revocation design.
- PKCE for public interactive clients; state and nonce validation.
- Exact redirect URI validation; no open redirects.
- Secure cookie flags and CSRF protection for browser BFF sessions.
- Rate limits and abuse detection on authentication and recovery endpoints.
- No passwords, access tokens, refresh tokens, private keys, or raw authentication assertions in logs.
- Audit login, logout, failed authentication, enrollment, privilege changes, approvals, revocation, and denied high-impact operations.
- Account recovery, MFA requirements, step-up authentication, break-glass access, and administrator delegation require explicit policies and tests.
- Tenant isolation must be tested at every data and service boundary.

## Consequences

### Positive
- Supports customer identity federation and avoids locking SmithOS to one identity vendor.
- Gives all clients a consistent authentication model while respecting host security mechanisms.
- Separates authentication from authorization and AI orchestration.
- Establishes a basis for device inventory, session control, enterprise policy, and audited agent delegation.

### Costs and trade-offs
- Requires an identity integration layer, token/session lifecycle management, key rotation, and provider interoperability testing.
- Native clients and web require different secure session implementations.
- Offline and hybrid operation require careful revocation and policy freshness design.
- Fine-grained authorization introduces service-side complexity and requires a central policy model without centralizing all enforcement into one fragile dependency.

## Initial SmithOS RBAC implementation

The first tenant-scoped reference implementation is in
`agent_os_access.identity.IdentityAuthorizationService`. It separates OIDC
authentication from SmithOS-local authorization and implements enrolled
principals, tenant-local roles, exact permission grants, expiring assignments,
explicit revocation, principal disablement, deny-by-default checks, and
tenant-filtered audit events. Identity-provider role and group claims do not
populate this authorization store.

Management operations require a trusted server-side administrator context
and an injected fail-closed management authorizer. That context is not a
credential and must never be deserialized from a client request. Resource-owning
services must still enforce resource ownership, contextual policy, delegation,
approval, and execution-time checks. The reference library is not yet wired
into the browser gateway or exposed as a remote API.

## Deferred decisions

- Identity provider products and supported federation profiles.
- Exact OAuth/OIDC library choices and protocol conformance profile.
- MFA, passkeys, conditional access, account recovery, and step-up policy.
- RBAC role catalog and ABAC/ReBAC policy language.
- Workload identity standard and service-to-service trust bootstrap.
- Token format, signing algorithms, key rotation cadence, revocation propagation SLOs.
- Device enrollment, attestation, posture signals, and trust levels.
- Offline authentication and break-glass procedures.
- Audit event taxonomy, retention, export, and tamper-evidence.

## Acceptance criteria

Before production authentication is enabled:
1. All five client surfaces complete a supported login and logout flow without embedding a client secret.
2. Invalid issuer, audience, signature, expiry, nonce, state, and redirect URI cases are rejected.
3. A user cannot access another tenant's resources by changing client request fields.
4. A client cannot elevate privileges by adding role, principal, tenant, approval, or policy fields.
5. Revoked sessions and disabled accounts are denied within a documented propagation bound.
6. Refresh credentials are protected, rotated or otherwise replay-protected, and revocable.
7. Agent workload identity is distinct from the human identity and its delegated scope is enforced.
8. Browser sessions resist CSRF and do not expose long-lived credentials to JavaScript.
9. Sensitive authentication material is absent from logs, crash reports, and telemetry.
10. Local Linux administrative access remains governed by local policy and is not implicitly granted by cloud SSO.
