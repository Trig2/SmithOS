# Authenticated issuer-bundle delivery

The dedicated device mTLS virtual host exposes an authenticated pending-assignment poll and serves an enrolled gateway's pinned issuer bundle. The gateway first calls:

`GET /fleet-mtls/v1/issuer-bundle-rollouts/pending`

The response contains at most 20 assignments for the identity derived from the verified client certificate. Only `pending` and `installed` targets are returned. The gateway then downloads each assigned bundle at:

`GET /fleet-mtls/v1/issuer-bundle-rollouts/{rollout_id}/bundle`

The endpoint is enabled only when fleet mode has a configured CA certificate
and `fleet.issuer_bundle_directory` is set. The directory contains public PEM
bundle files named exactly `<sha256-of-file-bytes>.pem`. Configure the
directory as a service-account-owned directory that is not group/world
writable. Bundle files must be regular files owned by the service account,
not group/world writable, and no larger than 1 MiB.

The API derives the requesting gateway identity from the independently
verified client certificate, looks up that gateway in the requested rollout,
and serves only the digest recorded for that target. It rejects unassigned
devices, revoked or otherwise untrusted certificates, symlinks, unsafe file
permissions, missing files, and digest mismatches. Responses are marked
`Cache-Control: no-store`.

Nginx exposes the download route only on the dedicated mTLS virtual host and
overwrites the verification and certificate headers from the live TLS
connection. The normal browser identity host continues to return 404 for all
`/fleet-mtls/` paths.

## Operator publication flow

1. Publish the canonical bundle using `scripts/publish-issuer-bundle.py`.
2. Place the output in the configured bundle directory under its SHA-256
   filename, preserving service-account ownership and restrictive write
   permissions.
3. Create a rollout whose digest exactly matches the published file and whose
   target list is explicit.
4. Each enrolled gateway fetches the bundle over its authenticated mTLS
   connection, validates and installs it with `NginxIssuerBundleInstaller`,
   then reports the observed digest and reload result.

The endpoints do not create rollouts or choose targets. The gateway's `IssuerBundleDeliveryAgent.run_pending()` polls the assignment list, verifies each bundle against the assigned SHA-256 digest before installation, and processes the rollout. The delivery path is authenticated and target-scoped, but a
gateway's report that it installed/reloaded the bundle is still a device
assertion; it is not remote attestation or independent proof of Nginx health.
