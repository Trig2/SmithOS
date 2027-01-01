# SmithOS Device CA Issuer Rotation Design

**Status:** Proposed  
**Scope:** Device client-certificate trust and issuer lifecycle  
**Parent milestone:** Immutable certificate revocation journal (PR #66)

## Context

The reference Device Certificate Authority currently accepts one self-signed root certificate and one signer. Replacing the root therefore creates an unsafe operational choice: either stop accepting certificates from the old issuer immediately, or continue trusting it without a bounded retirement process.

Issuer rotation must support a controlled overlap while preserving fail-closed authentication. It must also support emergency distrust after issuer-key compromise. A certificate's issuer distinguished name is not a unique identity; two different roots can have the same subject. Trust decisions must therefore use cryptographic identity, not subject-name matching alone.

## Decision

Introduce an explicit, fingerprint-addressed issuer trust set. Each configured issuer is an independently validated self-signed root certificate with a SHA-256 DER fingerprint and a lifecycle state:

- **staged** — validated and provisioned, but not accepted for authentication or selected for issuance.
- **active** — trusted for authentication and eligible for new issuance. Exactly one issuer is selected for issuance at a time.
- **retiring** — trusted for authentication during a bounded overlap, but not eligible for new issuance.
- **retired** — no longer trusted for authentication or issuance.
- **compromised** — immediately distrusted for authentication and issuance; this state is terminal.

The trust set is explicit deployment configuration and durable lifecycle state. A new issuer is never trusted merely because it appears in a presented certificate or is returned by an enrollment endpoint.

## Trust and issuance rules

1. Validate every provisioned root against the existing strict SmithOS root profile: self-issued, self-signature valid, currently valid, exact required critical Basic Constraints and Key Usage extensions, CA=true, and path_length=0.
2. Identify an issuer by lowercase SHA-256 fingerprint of its DER certificate. Subject and issuer names are supplementary consistency checks only.
3. For a presented leaf certificate, find candidates by issuer fingerprint recorded at issuance, then independently verify the leaf signature with that issuer public key. Reject missing, retired, compromised, malformed, or ambiguous trust matches.
4. Authentication accepts certificates from active and retiring issuers only, subject to the existing certificate registry status, validity, leaf profile, enrolled key, and device lifecycle checks.
5. Issuance uses exactly one explicitly selected active issuer and its corresponding signer. There is no implicit fallback to another signer when signing fails.
6. The signer certificate fingerprint must match the selected active issuer record before every issuance operation. A signer mismatch is a hard failure.
7. Same-subject roots are supported only when their fingerprints differ and the leaf's recorded issuer fingerprint selects exactly one candidate. Name-only issuer selection is prohibited.
8. The read-only Gateway verifier consumes the same explicit trust-set semantics, but receives public certificates and lifecycle state only. It never receives signer objects or private-key access.

## Rotation procedure

1. Provision and validate the replacement root and signer as staged.
2. Verify that the signer public-key identity matches the staged root certificate. Perform a non-production signing qualification before activation.
3. Activate the replacement issuer for issuance. The former active issuer becomes retiring in the same lifecycle transaction.
4. During overlap, newly issued certificates use only the replacement issuer. Existing certificates from the retiring issuer continue to authenticate until their normal expiry, revocation, or the configured retirement deadline.
5. Before retirement, inventory remaining certificates issued by the old fingerprint. Reissue or revoke them according to fleet policy.
6. Retire the old issuer only after the deadline and explicit administrative confirmation. Retirement immediately prevents authentication for all certificates from that issuer.
7. Keep retired issuer metadata for audit; never silently reactivate a retired or compromised issuer. Reintroduction requires a new trust record and explicit security review, and compromised fingerprints remain permanently denied.

## Emergency compromise procedure

A compromised issuer transitions directly to compromised. Authentication must deny all certificates bound to that fingerprint on the next request, without waiting for leaf expiry, CRL publication, or a cache timeout. The active issuance issuer must be switched to a separately provisioned and qualified key. The system must not automatically select a replacement.

Issuer-state changes must be audited with actor, reason, timestamp, old state, new state, issuer fingerprint, and a unique event identifier. The audit record is append-only. Administrative authorization and approval policy belong to the control plane and must be enforced before the lifecycle operation is invoked.

## Persistence and compatibility

- Add a trust-set table keyed by issuer SHA-256 fingerprint, containing the public certificate, lifecycle state, activation/retirement metadata, and audit metadata.
- Add an issuer fingerprint column to device certificate records. Existing rows must be backfilled only after their certificate signatures are verified against the currently configured legacy root. If verification fails, migration must stop rather than guess.
- Preserve existing certificate fingerprints, status, revocation history, and legacy device-ID extension compatibility.
- Migrate the single-root deployment configuration into one active trust record. Do not infer additional trusted issuers from the database or filesystem.
- Keep revocation state independent from issuer lifecycle: a valid issuer does not make a revoked leaf valid, and a non-revoked leaf is not valid under a retired or compromised issuer.

## Transaction and availability requirements

Issuer activation, old-issuer retirement-to-retiring, and issuance-selection update must be atomic. A partial transition must not leave two issuers eligible for issuance or no configured issuer. Compromise denial must take precedence over cached trust decisions. If trust state cannot be loaded or validated, authentication and issuance fail closed.

The Gateway verifier must refresh or receive trust-state changes with a documented maximum propagation delay. Until a reliable distribution and freshness mechanism exists, deployments must use a shared authoritative trust database or restart/reload procedure that makes compromise transitions effective before claiming multi-terminator support.

## Explicit non-goals

This design does not introduce intermediate CA chains, cross-signing, external PKI federation, CRL/OCSP publication, automatic CA key generation, HSM provisioning, or automatic certificate migration. The first implementation remains a set of independent self-signed roots and opaque signer adapters.

## Acceptance criteria for implementation

- Existing single-root deployments migrate without changing existing leaf certificate fingerprints or authentication behavior.
- Two distinct roots can be staged and validated, including roots with identical subject names.
- Only the explicitly active issuer can issue; signer/root mismatch and signer failure never trigger fallback.
- Both active and retiring issuers authenticate during overlap.
- Retired and compromised issuers are rejected immediately.
- Duplicate-subject roots cannot cause ambiguous issuer selection.
- Issuer state transitions are authorized, atomic, and append-only audited.
- Gateway verification uses the same trust decision and has a tested freshness/fail-closed contract.
- Tests cover migration, overlap, expiry, revocation interaction, same-subject roots, signer mismatch, retirement, compromise, and restart persistence.
