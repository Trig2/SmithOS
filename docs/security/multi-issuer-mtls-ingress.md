# Multi-issuer device mTLS ingress

The device inventory listener has two independent trust gates:

1. Nginx validates the presented client chain against
   `/etc/smithos-identity/device-issuer-bundle.pem`.
2. `FleetInventoryAPI` passes the presented leaf to
   `DeviceCertificateVerifier`, which reads the certificate and fleet
   registries read-only and checks the leaf fingerprint, stored issuer
   fingerprint, certificate profile, signature, validity, device lifecycle,
   and current issuer state.

Configure the verifier with the same `IssuerTrustStore` used by the Fleet CA
service. It accepts only issuers in `active` or `retiring` state. It rejects
staged, retired, compromised, unknown, or malformed issuer identities. Leaf
revocation and supersession are checked against the certificate registry on
every request; do not rely on TLS chain validation as a substitute.

## Planned rotation

1. Stage the new root in the issuer trust store.
2. Add the new public root to the Nginx issuer bundle while retaining the old
   active root. Install the bundle atomically and reload Nginx.
3. Activate the new issuer. The former active issuer becomes retiring.
4. Configure the Fleet CA signer map with the new issuer fingerprint and its
   matching signer. New issuance uses only the active issuer; there is no
   automatic signer fallback.
5. Keep the old root in the bundle and registry while valid old device
   certificates remain in service.
6. Retire the old issuer only after its leaf certificates have expired or been
   replaced and the operational trust bundle has been reconciled.

## Emergency compromise

Mark the issuer compromised in the trust store immediately. The application
verifier rejects its leaves on the next request, even if Nginx still has the
public root in its bundle. Then remove that root from the bundle, install the
bundle atomically, and reload Nginx. Do not automatically select a replacement
signer; explicitly activate and configure the replacement issuer.

## Operational boundary

The trust registry and verifier do not automatically distribute or reload
Nginx CA bundles. Bundle generation, integrity-protected distribution,
atomic replacement, reload acknowledgement, and fleet-wide convergence remain
deployment automation responsibilities. The bundle contains public CA
certificates only. Never distribute CA private keys to Nginx or Gateway.

## Local Nginx bundle publication

The repository includes `scripts/publish-issuer-bundle.py`. Run it as the
owner of the protected trust database and destination directory:

```sh
PYTHONPATH=/usr/lib/agent-os/fleet python3 \
  /usr/lib/agent-os/scripts/publish-issuer-bundle.py \
  --database /var/lib/smithos-device-fleet/issuer-trust.sqlite3 \
  --output /etc/smithos-identity/device-issuer-bundle.pem
```

The publisher opens the trust database read-only, validates each active or
retiring root and its SHA-256 fingerprint, and writes a deterministic public
PEM bundle. It refuses an empty trust set, malformed issuer records, symlink
paths, and unprotected database/output directories. It writes a same-directory
temporary file, fsyncs it, atomically replaces the destination, and fsyncs the
directory. The printed SHA-256 digest can be recorded by the deployment
controller as the expected bundle version.

This is a local publication primitive, not a fleet distribution controller.
It does not restart or reload Nginx, contact remote gateways, acknowledge
remote installation, or prove fleet-wide convergence. Those actions must be
performed by an authenticated deployment controller and independently
observed before an issuer is considered fully deployed.
