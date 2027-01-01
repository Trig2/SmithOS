# Signed issuer-bundle deployment

This milestone adds the rollout protocol and its controller/Gateway components.
It does not silently equate a successful HTTP request with a successful
installation: a node is acknowledged only after it validates the signed
manifest, validates every issuer root, atomically replaces its public bundle,
passes `nginx -t`, reloads Nginx, and returns the installed digest over its
pinned mutual-TLS connection.

## Trust model

- The controller signs canonical JSON manifests with an Ed25519 private key.
  The private key belongs only on the protected controller.
- Each Gateway pins the controller's Ed25519 public key and the SHA-256
  fingerprint of the controller's mTLS client certificate.
- The controller registry pins each Gateway's TLS server certificate
  fingerprint and uses a configured HTTPS endpoint.
- The Gateway endpoint is exposed only on a dedicated mTLS virtual host.
  Nginx verifies the controller client chain and overwrites the client
  certificate headers; the WSGI API independently checks the leaf SHA-256 pin.
- The Gateway agent validates the manifest signature, expiry, monotonic
  generation, payload size/digest, and every CA root's strict SmithOS root
  profile before changing files.
- The agent serializes concurrent updates, writes via same-directory
  temporary file + fsync + atomic replace, tests Nginx configuration, then
  reloads. A failed validation/reload restores the previous bundle and
  attempts to restore the prior Nginx configuration.
- Acknowledgements are persisted per node with the installed digest. Failed
  nodes can be retried from the controller's durable rollout record.

## Controller usage

Construct `IssuerDeploymentController` with a protected SQLite path and an
Ed25519 private key loaded from the controller's approved secret/key store.
Register each Gateway with its stable node ID, HTTPS endpoint, and SHA-256
fingerprint of its TLS server certificate. Generate the bundle with
`publish-issuer-bundle.py`, then call `create_rollout(bundle_path)` and
`dispatch(rollout, HTTPSIssuerDeploymentTransport(...))`.

The transport uses TLS 1.2 or newer, normal CA and hostname verification,
mutual TLS client credentials, and an additional exact SHA-256 peer pin.
The bundle, signed manifest, and signature are sent to the fixed
`/internal/v1/issuer-bundle` path. The transport returns the peer identity
only after the TLS peer pin succeeds. The controller compares that identity,
node ID, rollout ID, generation, status, and digest before persisting an
acknowledgement. Use `load_rollout(rollout_id)` to recover a durable rollout
after controller restart and retry failed nodes.

## Gateway configuration

The example `packaging/nginx/smithos-issuer-deployment.conf.example` defines a
separate TLS listener requiring a controller client certificate. It proxies
only the deployment path over a protected Unix socket and passes Nginx's
verified client certificate to `IssuerBundleDeploymentAPI`. The application
must be instantiated with:
- the Gateway's stable configured node ID,
- the controller Ed25519 public key,
- the pinned controller client-certificate SHA-256,
- the protected state database path,
- the issuer bundle destination,
- the Nginx binary and fixed reload command.

The WSGI service must set `smithos.gateway_node_id` from root-owned service
configuration, never from the HTTP request. Its Unix socket must be
inaccessible to untrusted local users. Do not expose the WSGI socket or the
deployment route on the browser/API virtual host.

## Operational semantics and remaining work

- `complete` means every enabled node in that rollout acknowledged the
  expected digest. `partial` and `failed` are not success.
- A node acknowledgement proves that the configured agent completed its local
  Nginx validation/reload path. It is not an independent external probe of
  live TLS handshakes or a guarantee that no process/network partition remains.
- The controller and Gateway WSGI classes are implemented, as is the pinned
  HTTPS transport and Nginx mTLS example. Production systemd socket/service
  packaging, protected key provisioning/rotation, controller API/RBAC,
  remote reachability probes, and fleet-wide periodic reconciliation are
  separate deployment integration work and must be completed before claiming
  unattended production rollout.
- A compromised issuer must be marked compromised in the issuer trust store
  first. The application verifier denies its certificates immediately; this
  controller then distributes a bundle excluding it. If a node is unreachable,
  its rollout remains failed/unacknowledged and must be treated as out of
  convergence until reconciled.
- No private CA signing key is included in any manifest or bundle.
