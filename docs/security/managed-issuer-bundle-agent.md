# Managed gateway issuer-bundle agent

SmithOS now has a privilege-separated Linux rollout path:

- smithos-issuer-bundle-agent.service runs as the unprivileged smithos-device-agent account and polls assigned rollouts over the existing OpenSSL 3 / PKCS#11 mTLS transport.
- smithos-issuer-bundle-agent.timer schedules bounded polling every 15 minutes, with boot delay, persistence, and randomized delay.
- smithos-issuer-bundle-installer.socket exposes a local Unix socket only to the smithos-device-agent group.
- smithos-issuer-bundle-installer.service runs the narrow root helper. It accepts only a length-prefixed public CA bundle, verifies the peer UID, checks that the exact issuer fingerprint set equals the active/retiring records in the root-owned issuer trust database, and then invokes the fixed Nginx installer. It has no general command interface.

The unprivileged agent cannot pass command paths, choose a destination, or ask the helper to execute arbitrary commands. The helper independently checks the bundle against the local trust registry; mTLS delivery and the rollout digest are additional controls, not substitutes for this local authorization check.

## Required configuration

Create /etc/smithos-device-agent/issuer-bundle-agent.json, root-owned and not group/world writable, readable by the service account. Its exact schema:

```json
{
  "origin": "https://identity.example.com",
  "openssl": "/usr/bin/openssl",
  "provider_path": "/usr/lib/x86_64-linux-gnu/ossl-modules",
  "openssl_config": "/etc/ssl/openssl.cnf",
  "key_uri": "pkcs11:token=SmithOS;object=device-auth;type=private",
  "certificate_path": "/etc/smithos-device-agent/device-client.pem",
  "trusted_ca_file": "/etc/smithos-device-agent/control-plane-ca.pem"
}
```

Paths and PKCS#11 URI are installation-specific. The client certificate must be the enrolled gateway certificate, and the key URI must resolve to its non-exportable private key. The PIN is supplied separately as the encrypted systemd credential smithos-device-pkcs11-pin; it is never stored in this JSON file.

Create /etc/smithos-device-agent/issuer-installer.json, root-owned and not group/world writable, with this exact schema:

```json
{
  "allowed_user": "smithos-device-agent",
  "trust_database": "/etc/smithos-device-agent/issuer-trust-snapshot.sqlite3",
  "destination": "/etc/smithos-identity/device-issuer-bundle.pem",
  "nginx": "/usr/sbin/nginx",
  "systemctl": "/usr/bin/systemctl"
}
```

The helper requires a root-owned, non-group/world-writable SQLite trust snapshot at the configured path. It reads the ca_issuers table and permits only a bundle whose complete fingerprint set equals the active and retiring issuers in that snapshot. The snapshot must be produced and refreshed from the authoritative IssuerTrustStore by a separately trusted administrative process. That snapshot publisher and its rotation lifecycle are not implemented in this change; do not enable the helper until this prerequisite exists and snapshot freshness is operationally enforced. Pointing the helper directly at an application-service-owned writable database would defeat the privilege boundary. The destination must be the path referenced by the dedicated device mTLS Nginx configuration.

## Enablement

Install the four unit files under /etc/systemd/system, ensure the smithos-device-agent system account and group exist, and provision the encrypted PKCS#11 PIN credential using the host's systemd credential workflow. Then run:

```sh
systemctl daemon-reload
systemctl enable --now smithos-issuer-trust-snapshot.timer
systemctl start smithos-issuer-trust-snapshot.service
systemctl enable --now smithos-issuer-bundle-installer.socket
systemctl enable --now smithos-issuer-bundle-agent.timer
```

The timer invokes the one-shot agent; it does not run a persistent polling daemon. Review systemctl status and the journal for the agent and helper. Failure reports are terminal for the affected target in the current rollout; an operator must create a new rollout after correcting the underlying issue.

## Trust and operational boundaries

- The agent service has no Linux capabilities and does not run as root.
- The helper accepts only the configured service account's UID over a local Unix socket and caps bundle size at 1 MiB.
- The helper re-reads active/retiring issuer state from the root-owned trust snapshot on every installation.
- The helper writes only the configured bundle destination and invokes only nginx -t and systemctl reload nginx with fixed argument vectors.
- The gateway's report remains a signed-in device's assertion of local reload success. This mechanism is not remote attestation.
- The root-owned snapshot service is a trusted policy bridge; protect the authoritative issuer database and administrative API. These unit files are not yet claimed to be installed or enabled by the live ISO.