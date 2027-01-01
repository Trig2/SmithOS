# Authenticated issuer-bundle rollout acknowledgements

SmithOS exposes a narrowly scoped gateway acknowledgement endpoint on the
**dedicated device mTLS virtual host**:

`POST /fleet-mtls/v1/issuer-bundle-rollouts/{rollout_id}/report`

The endpoint is mounted only when fleet services are enabled and the
`fleet.certificate_authority_certificate` setting is configured. Nginx must
terminate client TLS, require a trusted client certificate, and overwrite
`X-SmithOS-Client-Verify` and `X-SmithOS-Client-Cert` from the live TLS
connection. The normal browser identity virtual host returns 404 for every
`/fleet-mtls/` path.

## Request

The bounded JSON object accepts exactly:

- `observed_sha256`: lowercase SHA-256 digest of the locally installed,
  canonical issuer bundle.
- `nginx_reloaded`: boolean; true only after local Nginx validation and
  successful reload.
- `error_code`: optional bounded machine-readable failure code.

The request must not contain a gateway identity. The API derives identity from
`DeviceCertificateVerifier.authenticate()` and uses the resulting enrolled
device ID when reporting to `IssuerBundleRolloutStore`. A valid but unassigned
device cannot acknowledge a rollout. Certificate revocation, compromise,
expiry, inactive device lifecycle, and issuer trust-state changes are enforced
at request time.

## Response and state

A successful acknowledgement returns the rollout ID, certificate-derived
gateway identity, observed digest, and target state. A matching digest with
`nginx_reloaded=false` records `installed`; a matching digest with
`nginx_reloaded=true` records `reloaded`; a mismatch or supplied error
records `failed`. Convergence is true only when every explicit target is
`reloaded`.

## Security and remaining boundaries

- The endpoint does not create rollouts or select targets. Rollout creation
  remains an operator-controlled local store operation.
- It does not distribute the bundle. A separate authenticated delivery
  mechanism and gateway agent must fetch the intended bundle and invoke the
  local `NginxIssuerBundleInstaller`.
- It does not itself prove that a gateway honestly performed a reload; the
  certificate authenticates the reporting device, while the reported digest
  and reload result remain device assertions. Stronger remote attestation or
  independently observed gateway health is a separate control.
- The WSGI process and Nginx must share the fleet certificate registry and
  issuer trust state. Do not expose this endpoint on the browser host or trust
  client-supplied identity headers.
