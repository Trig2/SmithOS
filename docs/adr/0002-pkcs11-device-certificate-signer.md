# ADR 0002: PKCS#11-backed device certificate signing boundary

- Status: Proposed
- Date: 2027-01-01
- Scope: Agent OS Device Fleet certificate authority

## Context

SmithOS currently exposes a `CertificateSigner.sign(CertificateBuilder)`
adapter boundary. The reference test signer uses a software private key, while
the Linux endpoint key provider uses OpenSSL 3 and a PKCS#11 provider. The
server-side issuer private key must remain non-exportable and must not be
loaded into Python, copied to disk, passed in process arguments, or placed in
environment variables.

The Python `cryptography` X.509 builder expects a private-key object for
signing. It cannot directly consume an opaque PKCS#11 URI. Reusing the current
builder interface with a software-key shim or a mocked signer would therefore
not demonstrate hardware-token signing and could conceal an unsafe key-export
fallback.

## Decision

Do not implement a PKCS#11 issuer adapter by exporting or wrapping the token
private key. Replace the builder-oriented signer contract in a separately
reviewed change with an immutable certificate-signing request contract
containing only:

- issuer certificate and issuer public-key identity;
- device public key in DER SubjectPublicKeyInfo form;
- canonical device UUID and expected subject;
- random positive serial number;
- UTC validity interval;
- the exact SmithOS device leaf extension profile.

The adapter must produce the final DER/PEM certificate using an OpenSSL 3
provider operation that signs the exact DER TBSCertificate bytes with the
opaque PKCS#11 key. The Python authority must independently parse and validate
the returned certificate against every requested field and verify its
signature with the configured issuer public key before persisting it.

The implementation must not infer certificate fields from untrusted provider
output. The certificate template is constructed by SmithOS; the signer only
performs the cryptographic signature operation. Any low-level ASN.1 encoder
must have deterministic DER encoding and independent test vectors. A
well-maintained OpenSSL API/provider binding may be used if it can preserve the
opaque key boundary without exposing private material.

## Required PKCS#11 configuration

A future adapter configuration must be root-owned, non-symlinked and
non-writable by group/other. It may contain:

- absolute OpenSSL binary and provider module paths;
- a fixed OpenSSL provider configuration path;
- a strict PKCS#11 URI identifying the issuer private-key object;
- a root certificate path;
- a systemd credential name for the token PIN.

The PIN must be read through a protected credential file or provider-supported
secure credential mechanism. It must never be included in argv, logs, crash
messages, or environment variables. The adapter must use a fixed executable,
fixed provider configuration, bounded input/output, timeouts, a minimal
environment, no shell, and generic outward-facing errors.

At startup and before issuance, the adapter must verify that the issuer
certificate is the configured strict SmithOS root profile and that the token
public key matches the issuer certificate public key. A mismatch or unavailable
token must fail closed.

## Validation gates

1. Generate an issuer key inside an isolated SoftHSM token; never import or
   export its private key.
2. Export only the issuer public key and construct a matching self-signed root
   certificate for test trust bootstrap.
3. Sign a SmithOS leaf certificate whose public key is a separate device key.
4. Verify the leaf signature independently using the issuer certificate.
5. Verify all subject, serial, validity, SAN, EKU, Key Usage, Basic Constraints,
   SKI, AKI and SmithOS device-ID extension fields.
6. Prove that a mismatched token key, wrong PIN, missing token, malformed
   provider output and expired root all fail closed.
7. Exercise renewal and ensure failed signing leaves the existing active
   certificate unchanged.
8. Run the existing device certificate, enrollment, delivery and mTLS suites.

SoftHSM proves provider interoperability and opaque-key handling in a software
token. It does not prove TPM protection, hardware-backed key custody, physical
tamper resistance, production HSM compatibility, or vendor certification.

## Consequences

The immutable request contract and SoftHSM signing path are now implemented
and exercised in CI. The production Gateway still requires an explicitly
provisioned signer instance; its default WSGI factory does not create one.
The delivery API therefore remains unmounted unless the caller injects a
signer whose issuer certificate matches the configured CA. Production enablement
also requires operational rate limits, monitoring, authorized audit export,
and hardware-backed key custody qualification.

No production HSM/KMS integration or hardware qualification is claimed by this
decision.


## Implementation status: immutable request model

The first implementation stage adds an immutable
`CertificateSigningRequest` model and `CertificateSigningAdapter` protocol
in `agent_os_fleet.signing`. The request carries DER-encoded public issuer
certificate and device SubjectPublicKeyInfo, canonical device UUID, expected
subject, positive serial, UTC second-precision validity, and a bounded,
duplicate-free extension specification.

The immutable request model was subsequently connected to the authority's
issuance path through the opaque signer adapter. The active production WSGI
factory remains deliberately opt-in and does not silently provision a CA
signer.


## Follow-up: signing request input validation

The request model now verifies that the supplied issuer certificate is not
merely self-issued: its signature must verify against its own public key.
Unsupported issuer public-key algorithms fail closed. The requested subject is
restricted to the canonical SmithOS device common name derived from the device
UUID, and extension OID text must be canonical. Extension values are bounded
and checked for a single, minimally length-encoded DER value with no trailing
bytes. This framing check is not a substitute for full semantic DER validation
of each extension type.

These checks harden the contract boundary; they do not encode TBSCertificate,
invoke an HSM, or change the active issuance path.


## Implementation status: deterministic TBSCertificate DER

A standalone DER construction module, `agent_os_fleet.x509_der`, now
provides bounded length/TLV/SEQUENCE/INTEGER/OID/BIT STRING encoding,
canonical UTC validity-time encoding, X.509 extension encoding, and v3
TBSCertificate assembly from explicit public DER inputs. The tests exercise
DER boundary vectors and parse a wrapped certificate with the cryptography
library to confirm that the exact TBS byte sequence is preserved.

The encoder is used by the opaque issuer adapter to construct the exact
TBSCertificate and assemble the returned signature into a complete DER
certificate. The authority independently validates the resulting leaf
certificate before persistence. Caller-supplied issuer/subject Name,
AlgorithmIdentifier and SPKI inputs are checked for bounded outer SEQUENCE
framing; their semantic/profile validation remains a separate trust-boundary
requirement.


## Implementation status: opaque PKCS#11 issuer adapter

A first OpenSSL-provider-compatible issuer adapter is implemented in
`agent_os_fleet.pkcs11_ca_signer.PKCS11CertificateSigningAdapter`. It supports
P-256 ECDSA issuers and consumes the immutable public signing request. It
constructs the exact v3 TBSCertificate DER, delegates SHA-256 signing to an
opaque signer interface, assembles the outer certificate, parses it again,
checks the device SPKI and independently verifies the ECDSA signature with
the issuer public key.

The Linux PKCS#11 provider exposes the required
`public_key_thumbprint()` and `sign(message)` methods. The SoftHSM integration
script now provisions separate device and CA key objects in an isolated token,
constructs the issuer certificate from the token public key, composes the
provider with `PKCS11CertificateSigningAdapter`, and exercises full
`DeviceCertificateAuthority` enrollment, issuance, activation, authentication,
and failed-renewal safety. CI has passed this integration path. The unit tests
also retain a software-backed fake signer for focused adapter-contract tests.

This proves OpenSSL 3 / SoftHSM interoperability in a software token, not
production hardware custody. The production WSGI factory accepts an injected
signer but does not yet construct one from a server-side PKCS#11 configuration;
certificate delivery remains disabled by default.
