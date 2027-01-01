# SmithOS Enterprise Device & Fleet Management

- **Document:** SMITHOS-FLEET-001
- **Version:** 0.1.0
- **Status:** Foundation architecture

## 1. Purpose

The Fleet Management service manages enrollment, device identity, inventory, lifecycle, configuration policy, update coordination, and health for SmithOS-managed endpoints. It supports SmithOS Linux and capability-bounded Windows, macOS, and Android clients. The web console is an administrative client only.

## 2. Components

| Component | Responsibility | Trust boundary |
|---|---|---|
| Fleet API | Tenant-scoped device lifecycle and inventory APIs | Authenticated service |
| Enrollment Authority | One-time grants, challenge validation, certificate issuance | High-trust control plane |
| Device Identity Store | Device public keys, certificate metadata, lifecycle | Tenant-isolated data |
| Inventory Service | Validates and stores bounded inventory snapshots | Treats device reports as untrusted |
| Policy Service | Versions and signs declarative device policy | Deterministic authorization |
| Device Agent | Verifies and applies accepted policy locally | Endpoint trust boundary |
| Update Coordinator | Stages signed update metadata and rollout rings | No unsigned payload execution |
| Admin Console | Human fleet operations | Browser is untrusted |
| Audit Service | Lifecycle/action evidence and correlation | Append-only target; integrity design separate |

## 3. Device lifecycle

`pending -> active -> suspended -> active` (explicit reactivation) and `pending/active/suspended -> revoked`. Revoked is terminal for that device identity. Re-enrollment creates a new device identity and requires a fresh enrollment grant.

A device is not active merely because a client submitted an enrollment request. Server policy may require an administrator approval step after proof-of-possession validation.

## 4. Enrollment protocol

1. An authenticated tenant administrator or approved provisioning workflow creates a one-time enrollment grant with a bounded lifetime, platform constraint, and optional approval requirement.
2. The endpoint generates a device key pair locally and submits a CSR plus the enrollment grant.
3. The server validates grant digest, tenant, expiry, platform, use count, and policy. It issues a fresh random challenge bound to the grant and CSR public-key thumbprint.
4. The endpoint signs the challenge using the private key corresponding to the CSR.
5. The server verifies the signature, atomically consumes the grant, creates a pending device record, and records a correlation ID.
6. The reference service always creates a pending device. A trusted activation workflow must explicitly activate it after approval and certificate issuance; automatic activation is deferred until a CA integration exists.
7. The server issues a short-lived client certificate after activation. The endpoint stores it with the private key in the platform keystore.
8. The endpoint rotates certificates by authenticating with its current certificate and proving possession of the registered key. Revocation prevents subsequent control-plane authentication.

The enrollment API must not accept a device ID or tenant ID as proof of identity. The server assigns the device ID and derives tenant scope from the grant. CSR and challenge payload sizes are bounded.

### Reference service implementation

The initial Python reference service lives in `agent-os/fleet/agent_os_fleet`. It issues digest-stored one-time grants, validates CSR signatures and supported public-key types, creates a single challenge per grant, verifies endpoint proof of possession, and persists tenant-scoped pending/active device records. It supports explicit lifecycle transitions, tenant-filtered device lookup, and bounded inventory ingestion with per-device sequence replay rejection. All enrollments remain pending until a separate trusted activation decision; the current implementation never auto-activates a device.

The endpoint signs this exact UTF-8 message:

`SmithOS-Device-Enroll-v1:<challenge_id>:<hex-sha256-of-decoded-challenge-bytes>:<hex-sha256-of-DER-SPKI-public-key>`

The challenge value is base64url without padding. The server stores only its SHA-256 digest. The proof signature is base64url without padding and is verified with the CSR public key (RSA-PSS/SHA-256, ECDSA/SHA-256, or EdDSA as supported by the key type).

This is an in-process reference service, not yet an HTTP API or production service. The `DeviceAuthContext` must be constructed only by a trusted adapter after certificate validation; it is not safe to deserialize from a client request. Certificate issuance/rotation, CRL/OCSP or equivalent revocation distribution, hardware attestation, secure service deployment, rate limiting, and API authorization integration remain unimplemented. The response explicitly reports certificate issuance as not configured. No production-readiness or hardware-attestation claim is made.

## 5. Inventory contract

Inventory is a snapshot, not a command channel. The initial allowlist includes:
- Platform family and OS release/build.
- Device agent version and reported capability set.
- CPU architecture and logical core count.
- Memory capacity.
- Storage capacity and filesystem usage summaries (not file names or contents).
- Installed software identifiers/versions only where collection is enabled by policy.
- Last boot time and agent-reported health summary.

Do not collect user documents, message content, browser history, passwords, private keys, access tokens, or arbitrary process command lines. Sensitive serial numbers and hardware identifiers are disabled by default and require an explicit deployment policy and retention rationale.

Each snapshot includes schema version, collection timestamp, server receipt timestamp, agent version, source platform, and monotonically increasing per-device sequence. Server-side receipt order is authoritative for ingestion; stale sequence numbers are rejected.

## 6. Management operations

Management actions are typed operations, not arbitrary shell strings. Each operation includes action ID, schema version, target device ID, tenant-bound authorization context, issue/expiry times, idempotency key, policy version, and a detached signature. Device agents verify signature, audience, target, expiry, replay/idempotency, and supported schema before applying.

Initial safe operations may include policy refresh, inventory refresh, and agent health check. Configuration changes, lock/wipe, credential rotation, and update installation require separate capability design, approval, and platform-specific safety gates. Remote shell and arbitrary executable upload are explicitly excluded.

## 7. Outage and recovery

Devices retain last known-good signed policy and local authorization rules. Control-plane outages do not grant new privileges or disable local protections. Commands expire and are not executed after their deadline. The agent uses bounded retry with jitter and a local durable queue for safe telemetry. Recovery reconciles server desired state with locally applied policy without replaying expired operations.

## 8. Authorization and audit

Human administrators authenticate through the existing SmithOS Identity Gateway. Fleet permissions are exact, tenant-scoped permissions such as `fleet.devices.read`, `fleet.devices.enroll`, `fleet.devices.approve`, `fleet.devices.suspend`, `fleet.devices.revoke`, and `fleet.inventory.read`. Device certificate identity is separate from human sessions and SCIM provisioning credentials.

All lifecycle and policy actions are audited. The server derives tenant and actor from trusted authentication context; it never trusts a tenant identifier supplied in a request body. Audit records include actor/device reference, operation, outcome, timestamp, and correlation ID, excluding secret material.

## 9. Initial implementation boundaries

The reference enrollment and registry service is implemented, but remains in-process and is not production deployable. It does not yet implement a production certificate authority, native agents, hardware attestation, configuration rollout, remote wipe, update orchestration, or cross-platform enrollment UI. Those require separate implementation and security reviews.

## 10. Acceptance criteria

- Enrollment grants are one-time, short-lived, and tenant-bound.
- Device proof-of-possession is mandatory.
- Device IDs cannot authenticate.
- Lifecycle transitions are server-authorized and auditable.
- Inventory is allowlisted, bounded, versioned, and provenance-stamped.
- All API access is tenant-isolated and fail-closed.
- Remote actions are typed, signed, expiring, idempotent, and locally verified.
- Offline behavior preserves last known-good policy.


## 11. Device certificate trust lifecycle (reference implementation)

The reference certificate service is implemented in
`agent-os/fleet/agent_os_fleet/certificates.py`. It is deliberately separate
from the enrollment registry and accepts a `CertificateSigner` adapter. The
adapter exposes a configured X.509 CA certificate and signs a certificate
builder. Production adapters should delegate signing to an HSM, KMS, or
external CA; CA private keys must never be stored in the fleet database,
device records, source control, or ordinary application configuration.

The initial profile is a single self-signed root CA and short-lived device
client certificates. It enforces a CA basic-constraints/key-signing profile,
device `clientAuth` EKU, digital-signature key usage, a non-CA leaf, and a
device-specific URI SAN (`urn:smithos:device:<UUID>`). Device public keys are
taken from the key already bound during enrollment; callers cannot substitute
a different key during issuance. The signer result is checked against the
configured issuer and registered public-key thumbprint before persistence.

Certificate lifecycle behavior:
- Issue is allowed only for an enrolled pending or active device and only
  when no active certificate already exists.
- Renewal requires the active certificate fingerprint and atomically marks
  the previous certificate superseded when the replacement is committed.
- Revocation is immediate in the local registry and is checked on every
  authentication attempt.
- Authentication verifies the registered certificate fingerprint, validity
  interval, configured issuer signature, leaf profile, device URI, registered
  public-key thumbprint, and active fleet lifecycle state. It returns a
  trusted `DeviceAuthContext`; request JSON must never construct this context.
- Certificate validity is bounded to five minutes through 30 days (seven-day
  default). Only certificate PEM, serial, fingerprint, status, and lifecycle
  metadata are stored; no CA private key is stored.

This implementation is a reference trust registry, not a production CA
deployment. It does not implement certificate-chain building, intermediate
CAs, CRL/OCSP publication or federation, external CA/HSM adapters, TLS
termination/mTLS wiring, hardware-backed device keys, attestation, or
automated endpoint certificate installation. The current Gateway still does
not expose certificate issuance or inventory ingestion. A certificate is not
accepted unless a trusted adapter calls the authority service and passes its
verified context to the inventory service. Production activation must be
gated on successful issuance and an explicit trusted approval decision.


## 12. Mutual-TLS inventory ingress

The inventory endpoint is mounted only at
`POST /fleet-mtls/v1/inventory` and is intended for a dedicated Nginx
virtual host, not the browser identity hostname. Deploy
`packaging/nginx/smithos-device-mtls-ingest.conf.example` as a separate
server block with a distinct DNS name. Configure its TLS server certificate
and install the device CA certificate at
`/etc/smithos-identity/device-ca.pem`. The same CA certificate must be
configured in the Gateway's root-owned fleet configuration:

```json
{
  "fleet": {
    "enabled": true,
    "certificate_authority_certificate": "/etc/smithos-identity/device-ca.pem"
  }
}
```

The ordinary identity virtual-host snippet explicitly returns 404 for the
mTLS inventory path. The dedicated server requires a client certificate at
the TLS layer, overwrites the two internal identity headers with Nginx's
verified connection state and escaped peer certificate, and forwards only
the inventory route to the private Gateway Unix socket. Do not expose the
Gateway socket directly to the network or reuse the mTLS virtual host for
browser/API traffic.

The Gateway independently checks the presented certificate against its
local certificate registry: exact registered SHA-256 fingerprint, active
revocation status, validity interval, configured issuer signature, client
authentication EKU, non-CA leaf profile, device URI identity, enrolled key
thumbprint, and active device lifecycle. The resulting trusted device context
is then passed to the existing bounded inventory validator. Inventory
sequence numbers remain monotonic and replayed snapshots are denied.

The Gateway uses a read-only `DeviceCertificateVerifier`; it cannot issue
certificates or access CA private keys. A root-owned, non-group/world-writable
PEM CA certificate is read at startup. Nginx performs TLS client-certificate
verification and the application performs a second registry/signature check.
Both layers are required. The ordinary hostname's explicit 404 is a defense
against client-supplied proxy headers being mistaken for TLS assertions.

This milestone does not provide a public certificate issuance endpoint,
device-side certificate installation/rotation agent, CRL/OCSP publication,
intermediate CA chains, hardware attestation, or production HSM/KMS signer.
Certificate revocation is enforced by the Gateway registry on every
inventory request; revocation propagation to other TLS terminators is outside
this reference deployment. The sample Nginx server block must be validated
and adapted to the deployment's TLS and network policy before production use.


## 13. Endpoint enrollment agent core

The platform-neutral client core lives in
`agent-os/fleet/agent_os_fleet/agent.py`. It implements the existing
single-use enrollment protocol:

1. Ask a platform keystore provider to generate a device key and CSR.
2. Verify that the CSR is self-signed and its public-key thumbprint matches
   the provider's reported key identity.
3. Submit the CSR and one-time enrollment grant to the challenge endpoint.
4. Validate the challenge response schema, UUID, 32-byte challenge,
   expiration and returned key thumbprint.
5. Sign the protocol's domain-separated challenge message through the
   keystore provider; private key bytes are never returned to this client.
6. Submit the proof and accept only a server response that identifies the
   same key and leaves the device in `pending`.

The core deliberately has no default file-based key provider or HTTP stack.
Deployments must supply a `DeviceKeyProvider` backed by the operating
system's protected key facilities and an `EnrollmentTransport` that enforces
HTTPS certificate validation, bounded requests/responses, no redirects to
untrusted origins, and redacted error handling. The platform implementation
matrix is:

| Platform | Required key custody adapter | Current status |
| --- | --- | --- |
| SmithOS/Linux | TPM2, PKCS#11, or another protected system keystore | Interface only |
| Windows | CNG/KSP with TPM-backed non-exportable key where available | Interface only |
| macOS | Keychain/Secure Enclave where supported | Interface only |
| Android | Android Keystore with hardware-backed key where available | Interface only |

A provider must create a non-exportable signing key, expose only the CSR,
public-key thumbprint and signing operation, atomically install a matching
certificate, and never export private-key material. Software-only key
providers must be explicitly identified as lower assurance and must not
silently fall back from hardware-backed storage.

The optional `trusted_issuer` passed to the agent is an out-of-band trust
anchor. Certificate installation fails closed unless the certificate issuer,
signature, validity interval, device URI SAN, client-auth EKU, non-CA
constraints and public-key thumbprint all match. The agent does not treat a
certificate delivered by the enrollment API as trusted merely because it was
returned over HTTPS.

This is an enrollment client core, not a complete installed endpoint daemon.
No native Windows/macOS/Android/Linux keystore adapters, HTTP transport,
certificate delivery endpoint, automated renewal scheduler, inventory
collection policy, or service installer is included yet. The current server
completion response still reports `certificate_issuance: not_configured`;
the device remains pending until the CA is configured and a trusted
administrator activates it after certificate issuance.


### HTTPS enrollment transport

The client now includes `HTTPSJSONTransport` in
`agent-os/fleet/agent_os_fleet/transport.py`. It uses the standard-library
TLS client with certificate-chain and hostname verification required. It
accepts only an HTTPS origin without embedded credentials or URL path, and
only fixed relative API paths; it does not follow redirects or consult
environment proxy settings. JSON request and response sizes are bounded,
duplicate response keys are rejected, response content type and status are
checked, and connections are closed after each request. Errors are reduced
to stable messages and do not include grant tokens or request bodies.

The transport uses the system trust store by default. Enterprise deployments
that need a private enrollment CA may supply a separately provisioned
`SSLContext`, but it must retain `CERT_REQUIRED` and hostname checking.
This transport is for the public grant/challenge enrollment flow; it does not
implement device-certificate mTLS inventory transport or certificate renewal.


## 13. Linux one-shot enrollment service

A first systemd runner is provided by
`agent-os/fleet/agent_os_fleet/agent_service.py` and
`packaging/systemd/smithos-device-agent-enroll.service`. It runs as the
dedicated unprivileged `smithos-device-agent` account, reads its one-time
enrollment grant through a systemd encrypted credential, loads a root-owned
configuration and issuer certificate, and invokes the platform-neutral
enrollment client. The service has no Linux capabilities, uses a private
device namespace, a strict filesystem view, a private temporary directory,
and a bounded one-shot execution. It never places the grant on the command
line or emits it in logs.

The configured keystore provider is an optional separately installed Python
module with the `smithos_device_keystore_` prefix. The runner verifies that
the provider module resides in a root-owned, non-writable system Python path
and implements the `DeviceKeyProvider` contract. It does not dynamically
load arbitrary paths or provide a file-backed key fallback. The example
configuration names `smithos_device_keystore_tpm2` as the intended provider
slot, but that TPM2 provider is **not implemented or packaged by this
milestone**. The service will fail closed until a reviewed provider module is
installed. Its private-device sandbox also means direct TPM device access is
not granted; any future hardware-provider deployment needs a separately
reviewed, narrowly scoped systemd device-access policy.

Provision the configuration at
`/etc/smithos-device-agent/agent.json`, the public issuer certificate at
`/etc/smithos-device-agent/device-ca.pem`, and an encrypted systemd
credential at
`/etc/credstore.encrypted/smithos-device-enrollment`. The example JSON is
`packaging/config/smithos-device-agent.example.json`. Config and CA files
must be root-owned regular files, with no group/world write permission or
symlinked path components. The credential must be created with systemd's
`systemd-creds` tooling for the target host.

This service is currently an explicit one-shot enrollment runner, not a
resident daemon or timer. It performs proof-based enrollment and reports the
server-assigned device ID and `pending` state. The server currently returns
`certificate_issuance: not_configured`; there is no certificate delivery,
renewal, mTLS inventory reporting, periodic retry, or lifecycle activation
in this runner. Do not enable it as a fleet-wide deployment until a native
keystore provider and the server-side certificate delivery workflow have
both been implemented and reviewed.


## 14. Linux PKCS#11 hardware keystore adapter

The Linux endpoint agent now includes
`agent-os/fleet/smithos_device_keystore_pkcs11.py`, an OpenSSL 3 provider
adapter for a pre-provisioned PKCS#11 private-key object. The provider creates
CSRs, signs enrollment challenges and derives the public-key thumbprint
through an OpenSSL PKCS#11 provider URI. It does not import, serialize, or
write private-key bytes. The certificate is public material and is installed
atomically in the agent's private state directory after its public key is
checked against the token key.

The provider requires an OpenSSL 3 PKCS#11 provider installed from a trusted
system package, an administrator-provisioned token/key object, a root-owned
provider configuration, and a systemd encrypted credential named
`pkcs11-pin`. The PIN is referenced using a PKCS#11 `pin-source` URI; it is
not put in process arguments or environment variables. The example files are
`packaging/config/smithos-device-agent-pkcs11.example.json` and
`packaging/config/openssl-pkcs11.cnf.example`. The systemd unit loads the PIN
as an encrypted credential.

This is a PKCS#11 adapter, not a claim that every TPM supports PKCS#11. A
TPM2 deployment must install and configure a compatible TPM2-backed PKCS#11
token/provider (for example, one supplied by the platform distribution),
provision the named key object under an approved TPM authorization policy,
and verify the provider's OpenSSL 3 compatibility. The repository does not
provision TPM objects, choose TPM PCR policies, enroll TPM ownership,
configure token PINs, or bundle a vendor PKCS#11 provider. The example
OpenSSL module path is architecture/distribution dependent and must be
adjusted to the installed provider.

The adapter's tests mock OpenSSL and validate URI handling, PIN secrecy,
CSR/key binding, certificate installation and failure behavior. They do not
prove hardware-backed execution. A real TPM/PKCS#11 integration test and
mTLS client transport using the opaque key handle remain required before
fleet deployment. The current enrollment API also still reports
`certificate_issuance: not_configured`; server-side certificate delivery
and renewal are not yet wired to this endpoint provider.


## 15. PKCS#11-backed mutual-TLS transport

`agent-os/fleet/agent_os_fleet/mtls_transport.py` adds
`OpenSSLMTLSJSONTransport`, a Linux transport that uses OpenSSL 3
`s_client` with the device certificate and the opaque PKCS#11 key URI.
The private key remains in the token; the adapter does not export it or
materialize a PEM private-key file. The PIN is supplied only through a
`pin-source` credential file reference.

The transport pins the HTTPS origin and API path shape, sends POST-only JSON,
uses SNI and hostname verification, requires successful chain verification
against an explicitly configured server CA file, and presents the installed
device certificate for client authentication. It rejects redirects, duplicate
HTTP headers, transfer-encoded responses, missing or inconsistent content
lengths, duplicate JSON keys, non-JSON responses, and oversized messages.
OpenSSL is invoked without a shell and with a minimal environment; failures
are returned as stable non-secret errors.

This is a transport primitive and provider factory, not yet an end-to-end
fleet reporting workflow. The enrollment API still does not deliver a device
certificate, and the Linux one-shot service still uses ordinary server-
authenticated HTTPS for initial grant/challenge enrollment. A subsequent
milestone must add server-side certificate issuance/delivery, then a
certificate-aware inventory reporter and service lifecycle that only uses
mTLS after certificate installation. The SoftHSM CI test validates PKCS#11
provider interoperability with a software token; it does not establish TPM
hardware custody, PCR policy, or production CA interoperability. The mTLS
transport's live TLS handshake against the dedicated Fleet ingress remains
an integration acceptance gate.


## 16. Proof-of-possession certificate delivery

The certificate authority now provides a two-step certificate retrieval
contract for a device whose certificate has already been issued:

1. The device requests a short-lived delivery challenge using its device ID.
2. The service returns a random 256-bit nonce, challenge ID, certificate key
   thumbprint, and expiry.
3. The device signs the domain-separated message
   `SmithOS-Device-Cert-Delivery-v1:<challenge-id>:<nonce-digest>:<device-id>:<certificate-fingerprint>:<key-thumbprint>`
   with its registered private key.
4. The service verifies the signature against the public key bound to the
   enrolled device and returns the still-active certificate only once.

Challenges are persisted in the certificate registry, expire after two minutes
by default (configurable only within 15 seconds to five minutes), and are
consumed atomically. The delivery check rejects revoked, superseded, expired,
or key-mismatched certificates and devices outside pending/active lifecycle.
The private key is never requested or transmitted.

This is a certificate-authority service contract, not yet a public Gateway
route or a complete endpoint workflow. Production wiring still requires an
approved signer integration and explicit rate limiting/abuse controls for the
public challenge endpoint. Certificate issuance and delivery remain separate
from device activation; the device remains pending until a trusted
administrator activates it after the certificate is registered.

## 17. Endpoint certificate delivery client

The endpoint-side retrieval flow is implemented by
`DeviceCertificateDeliveryAgent` in
`agent-os/fleet/agent_os_fleet/certificate_delivery.py`. It requests a
short-lived challenge for the server-assigned device ID, verifies that the
challenge names the same device and the local keystore's public-key
thumbprint, and signs the server's domain-separated delivery message through
the non-exportable key provider. The challenge includes the active
certificate's SHA-256 fingerprint so the endpoint can bind its proof to the
exact certificate selected by the authority.

The completion response is treated as untrusted input. Before installation,
the client checks its certificate fingerprint and serial metadata, then
reuses the enrollment agent's certificate validation for issuer trust,
signature, validity, device URI SAN, client-auth EKU, non-CA constraints,
and public-key binding. Only after all checks pass does it call the platform
keystore's certificate installation method. The private key is never
exported.

The client contract uses:
- `POST /fleet/v1/certificates/delivery/challenge` with `device_id`.
- `POST /fleet/v1/certificates/delivery/complete` with `device_id`,
  `challenge_id`, and the base64url proof signature.

These paths define the client contract only. The Identity Gateway does not
yet mount the delivery routes, and the reference WSGI configuration still
constructs a read-only certificate verifier rather than a signing authority.
Do not configure endpoint agents to call these paths until a separately
reviewed Gateway signer integration and public route are deployed. The current
client test uses a fake transport and software test key; it does not establish
production CA, TPM, or end-to-end deployment readiness.

## 18. Certificate delivery WSGI API boundary

`DeviceCertificateDeliveryAPI` implements the two proof-gated POST routes
and is optionally routable through `SCIMMountedApplication`. It returns
certificate material only after the authority verifies the device's signed
challenge. Responses are non-cacheable, request bodies are bounded, duplicate
JSON keys are rejected, and unknown fields or methods are denied.

The authority currently permits at most five outstanding, unconsumed delivery
challenges per device. This is a persistent per-device concurrency bound, not
a complete abuse-control system: it does not rate-limit by source network,
protect against distributed request floods, or replace edge/WAF controls.
Production deployments must add infrastructure-level rate limits and
monitoring.

The WSGI production factory deliberately does not construct or mount this API.
It only constructs the read-only verifier when the CA certificate path is
configured. No production signer configuration, HSM/KMS integration, or
certificate-issuing endpoint is enabled by this change. The API must only be
mounted by an explicitly configured deployment that injects an approved
`DeviceCertificateAuthority` backed by a production signer. The endpoint
routes do not require a browser session because the certificate delivery
challenge is authenticated by device-key proof, not a user session.


## 19. Certificate delivery abuse controls

Delivery challenge completion now permits at most three invalid proof attempts
for a single challenge. Each invalid cryptographic proof increments a
persistent counter; the third failure consumes the challenge, and subsequent
attempts are denied even if a valid signature is later supplied. Successful
proof still consumes the challenge atomically. Existing databases are upgraded
in place with a bounded failed_attempts column.

The WSGI delivery API now requires an application/json content type and a
strict decimal Content-Length between 1 and 4096 bytes before reading the
request body. This rejects ambiguous framing and non-JSON submissions before
parsing. Duplicate JSON keys, unknown fields, and unsupported methods remain
rejected.

The authority also persists a minimal security event journal for
challenge creation, rejected proofs, exhausted challenges, and successful
certificate delivery. Events contain device/challenge identifiers, event
type, and timestamp only; they do not contain nonces, signatures, or
certificate private material. This journal is an internal persistence
primitive, not yet a separately authorized administrative audit API.

These controls constrain replay and per-challenge guessing. They do not
provide source-address throttling, distributed rate limiting, edge request
quotas, or production monitoring; those remain deployment requirements. The
production WSGI factory continues not to mount the delivery API without an
explicit approved signing-authority integration.


## 20. Certificate signer output validation

The Certificate Authority now validates the complete signed leaf certificate
before persistence. In addition to issuer signature and enrolled public-key
binding, it checks the exact requested serial number, subject and validity
window, and requires the SmithOS device leaf extension set: non-CA Basic
Constraints, digital-signature-only Key Usage, clientAuth EKU, the exact device
URI SAN, Subject Key Identifier, Authority Key Identifier, and the SmithOS
device-ID extension. Unexpected, missing, or altered extensions are rejected.

This check treats the configured signer as a trusted cryptographic component
but does not blindly trust its output. A malformed or misconfigured signer
cannot cause an incorrectly profiled certificate to be stored or delivered.
The signer itself still requires independent HSM/KMS security review and
deployment qualification; this validation is not a substitute for key custody,
provider health monitoring, or external CA interoperability testing.
