# ADR-0002: Enterprise device identity and enrollment

- **Status:** Proposed
- **Date:** 2027-01-01
- **Decision owners:** SmithOS architecture
- **Scope:** SmithOS-managed Linux devices and supported Windows, macOS, and Android clients

## Context

SmithOS requires a fleet-management plane for enrollment, inventory, policy distribution, update coordination, and device lifecycle operations. A device record or authenticated user session is not sufficient proof that a device is the enrolled endpoint. Enrollment must resist token disclosure, replay, cross-tenant registration, and unauthorized device replacement.

The management plane may be unavailable or unreachable. A device must continue enforcing its last accepted local policy and must not interpret loss of connectivity as authorization to relax controls.

## Decision

### Device identity

1. Every enrolled installation receives a unique, opaque SmithOS device ID scoped to one tenant.
2. The device generates its own asymmetric key pair. Private key material remains in the strongest supported platform keystore (TPM-backed key where available on Linux/Windows, Secure Enclave/Keychain where available on Apple platforms, Android Keystore on Android). Software-backed storage is explicitly reported as a lower assurance level.
3. Enrollment proves possession of the generated key by signing a server challenge and submitting a CSR. The server validates the challenge, tenant-bound one-time enrollment grant, CSR key, and device registration policy before issuing a client certificate.
4. Device certificates are short-lived, rotated using proof of possession, and revocable. Certificate authentication establishes device identity, not user identity or permission to execute an administrative operation.
5. Device identifiers are never accepted as authentication credentials.

### Enrollment lifecycle

The authoritative lifecycle is `pending`, `active`, `suspended`, and `revoked`. Only the server may transition a device to active, suspended, or revoked. Enrollment grants are tenant-bound, single-use, time-limited, purpose-bound, and stored as one-way digests. A grant is consumed atomically with device registration. Replay, expired grants, mismatched tenant, and invalid proof fail closed.

Deployments may require administrator approval before activation. Approval is a separate explicit transition and is audited. A re-enrollment never silently replaces an existing device identity or key.

### Inventory and provenance

Inventory is untrusted device-reported data. Every inventory snapshot records collection time, server receipt time, agent version, schema version, and source platform. Inventory must not contain secrets, access tokens, private keys, browser history, message content, or arbitrary file contents. Collection is limited to a documented allowlist of operational attributes. The server preserves provenance and does not treat reported hardware/software values as cryptographic attestation.

### Management authority

The fleet service is a control-plane API, not a remote root shell. All management actions use typed, versioned operations with exact scopes, tenant and device binding, expiry, idempotency, deterministic policy evaluation, and audit. High-impact actions require explicit approval and local enforcement. Remote arbitrary command execution is out of scope.

The local device agent verifies signatures, audience, expiry, target device, policy version, and action schema before applying configuration. It rejects stale or replayed operations. The agent retains the last known-good policy and continues local enforcement during control-plane outages. No policy update may silently broaden privilege.

### Cross-platform constraints

- SmithOS Linux may use a dedicated system service with narrow privileged helpers.
- Windows and macOS use signed native agents and platform-supported service/permission models.
- Android uses app sandbox and Android Keystore; background execution and device-management authority depend on enrollment mode and platform policy.
- Web clients are administrative interfaces only. A browser is not a device agent and cannot hold device private keys on behalf of the endpoint.

### Security and privacy

- Tenant isolation is enforced in storage queries and authorization, not by client-supplied tenant IDs.
- Human administrator identity and device workload identity remain separate.
- Device certificates are not transferable between devices.
- Secrets are never returned in list/detail APIs.
- Inventory retention and collection are configurable and documented.
- Revocation blocks new authenticated control-plane operations; offline local controls remain enforced.
- All lifecycle and management actions produce tenant-scoped audit events with correlation IDs and no credential material.

## Consequences

This design creates a cryptographic device identity independent of the user's login and provides a base for fleet inventory and policy management. It requires secure key storage, certificate issuance/rotation/revocation infrastructure, server-side enrollment grant management, and a local agent before remote operations can be considered safe.

Initial implementation must not claim hardware attestation merely because a key is stored in a platform keystore. Hardware-backed assurance is reported only when the platform and verifier can establish it.

## Acceptance gates

- Enrollment grant is single-use, tenant-bound, purpose-bound, expires, and is stored only as a digest.
- Challenge signature proves possession of the CSR public key.
- A device cannot enroll or read inventory across tenants.
- Revoked/suspended devices cannot authenticate for management operations.
- Replayed challenges and grants are rejected.
- Inventory is schema-bounded, provenance-stamped, and excludes secret-bearing fields.
- Device lifecycle and admin actions are auditable.
- Offline behavior preserves last known-good local policy.
- No arbitrary remote shell or unrestricted command endpoint is introduced.
