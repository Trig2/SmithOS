# Issuer-bundle rollout state

The local publisher creates a deterministic PEM file. This module adds a
durable rollout ledger, but deliberately does not distribute files, invoke
remote commands, expose an HTTP route, or reload Nginx.

A control-plane adapter may create a rollout with the expected SHA-256 digest
and explicit gateway identities. Each report must be associated with an
identity independently authenticated from its mTLS client certificate by
the certificate verifier. Never trust a gateway identity from request JSON
or an untrusted forwarding header.

A target remains pending until it reports the exact expected bundle digest.
It becomes installed when the digest matches but successful Nginx reload has
not yet been observed. It becomes reloaded only when the digest matches and
the gateway reports local Nginx configuration validation and reload completed.
A digest mismatch or explicit safe error code marks the target failed. Failed
and reloaded targets are terminal for that rollout; retry with a new rollout
ID rather than rewriting history.

Fleet convergence is true only when every explicit target is reloaded. An
empty target set is prohibited. The ledger stores append-only state events.
It does not itself prove the truth of a gateway report: that depends on the
authenticated transport and gateway-side agent implementation, which remain
separate required work.
