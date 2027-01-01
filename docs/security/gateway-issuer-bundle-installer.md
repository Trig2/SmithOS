# Gateway-side issuer-bundle installation

`NginxIssuerBundleInstaller` is the local execution primitive for a gateway
agent. It accepts PEM bytes only after the caller has authenticated the
control-plane delivery channel and authorized the target gateway. It validates
every certificate against SmithOS's strict current root CA profile, rejects
duplicate or malformed certificates, computes the canonical bundle digest,
and writes the public-only bundle using a same-directory temporary file,
fsync, and atomic replacement.

It then executes only fixed argument vectors: `nginx -t` followed by
`systemctl reload nginx`. No shell is involved and command paths cannot be
provided by the bundle. If validation or reload fails, the previous bundle is
restored (or the newly-created destination removed); the old configuration is
tested and reloaded when possible. A successful return is the only state
eligible to be reported as `reloaded` to the rollout ledger.

This primitive does not create an HTTP endpoint, perform mTLS authentication,
download a bundle, choose rollout targets, or independently prove the
authenticity of a caller. A privileged, narrowly scoped systemd service and
authenticated control-plane integration are still required before production
deployment. Run it with a dedicated identity that can write only the bundle
directory and invoke only the required Nginx/systemd operations.
