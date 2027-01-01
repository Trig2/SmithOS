# Managed gateway issuer-bundle agent

SmithOS provides a privilege-separated Linux rollout path:

- `smithos-issuer-bundle-agent.service` runs as the unprivileged `smithos-device-agent` account and polls assigned rollouts over the OpenSSL 3 / PKCS#11 mTLS transport.
- `smithos-issuer-bundle-agent.timer` schedules bounded polling every 15 minutes, with a boot delay, persistence, and randomized delay.
- `smithos-issuer-bundle-installer.socket` exposes a local Unix socket to the dedicated device-agent group.
- `smithos-issuer-bundle-installer.service` runs the narrow root helper. It accepts only a length-prefixed public CA bundle, verifies the peer UID, checks that the exact issuer fingerprint set equals the active/retiring records in the root-owned trust snapshot, and invokes the fixed Nginx installer.
- `smithos-issuer-trust-snapshot.service` reads the authoritative `IssuerTrustStore` selected by the protected gateway configuration and atomically publishes a root-owned snapshot.
- `smithos-issuer-trust-snapshot.timer` refreshes that snapshot every five minutes. The helper rejects a missing, stale (over 15 minutes), or future-dated snapshot.

The unprivileged agent cannot pass command paths, choose a destination, or request arbitrary command execution. The helper independently checks the bundle against the local trust snapshot; mTLS delivery and the rollout digest are additional controls, not substitutes for this local authorization check.

## Required host preparation

This integration is Linux-only and is not currently installed or enabled by the SmithOS bootstrap ISO. Do not enable the units until the gateway, Nginx, PKCS#11 provider, enrolled device identity, and configuration below have been provisioned.

Create the service account and group, then create the configuration directory before starting the snapshot service. The systemd units use strict filesystem protection and expect this directory to exist:

```sh
groupadd --system smithos-device-agent
useradd --system --gid smithos-device-agent --home-dir /nonexistent --shell /usr/sbin/nologin smithos-device-agent
install -d -o root -g root -m 0755 /etc/smithos-device-agent
```

If the account or group already exists, verify its identity and do not recreate it. The directory must remain root-owned and not group/world writable.

## Required configuration

Create `/etc/smithos-device-agent/issuer-bundle-agent.json`, root-owned and not group/world writable, readable by the service account. Its exact schema:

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

Paths and the PKCS#11 URI are installation-specific. The client certificate must be the enrolled gateway certificate, and the key URI must resolve to its non-exportable private key. The PIN is supplied separately as the encrypted systemd credential `smithos-device-pkcs11-pin`; it is never stored in this JSON file.

Create `/etc/smithos-device-agent/issuer-installer.json`, root-owned and not group/world writable, with this exact schema:

```json
{
  "allowed_user": "smithos-device-agent",
  "trust_database": "/etc/smithos-device-agent/issuer-trust-snapshot.sqlite3",
  "destination": "/etc/smithos-identity/device-issuer-bundle.pem",
  "nginx": "/usr/sbin/nginx",
  "systemctl": "/usr/bin/systemctl"
}
```

The snapshot publisher reads `state_directory` from the root-owned `/etc/smithos-identity/gateway.json` and reads `issuer-trust.sqlite3` from that directory. The production gateway creates and maintains this `IssuerTrustStore` when fleet certificate verification is enabled and the device CA certificate is configured. The snapshot publisher runs with only `CAP_DAC_READ_SEARCH` so it can read the gateway service's protected state database; it writes a separate root-owned snapshot under `/etc/smithos-device-agent`.

The root-owned snapshot is a trusted policy bridge. Protect the gateway configuration, state directory, issuer-administration API, and gateway service account. The source database must remain service-owned and not group/world writable. The snapshot is validated again by the helper on every install and has a 15-minute maximum age.

The Nginx configuration must contain the dedicated device mTLS locations and route the rollout endpoints to the identity gateway. The configured bundle destination must be the exact path referenced by that Nginx configuration. The helper's configured Nginx and systemctl paths must be trusted, root-owned executables.

## Debian package installation and enablement

Build the runtime package from the repository root on Debian or Ubuntu with
`debhelper` and `dpkg-dev` installed:

```sh
dpkg-buildpackage --build=binary --no-sign
sudo dpkg -i ../smithos-issuer-rollout-agent_0.1.0-1_all.deb
sudo systemd-sysusers
sudo systemd-tmpfiles --create
```

The package installs the fleet Python modules, six unit files, the
`smithos-device-agent` sysusers definition, the device-agent tmpfiles policy,
and non-secret JSON examples under
`/usr/share/doc/smithos-issuer-rollout-agent/examples`. It deliberately does
not enable or start any unit. It also does not install the identity gateway,
Nginx configuration, PKCS#11 provider, device certificate, or any credentials;
those remain separate host-provisioning responsibilities.

Provision and verify all required configuration, Nginx routes, enrolled device
identity, and encrypted PKCS#11 PIN credential before enabling services. Then
run:

```sh
systemctl daemon-reload
systemctl enable --now smithos-issuer-trust-snapshot.timer
systemctl start smithos-issuer-trust-snapshot.service
systemctl enable --now smithos-issuer-bundle-installer.socket
systemctl enable --now smithos-issuer-bundle-agent.timer
```

Confirm that the snapshot exists, is root-owned, and is fresh before enabling the installer socket or agent timer. Review `systemctl status` and the journal for the snapshot publisher, agent, and helper. Failure reports are terminal for the affected target in the current rollout; an operator must create a new rollout after correcting the underlying issue.

## Trust and operational boundaries

- The agent service has no Linux capabilities and does not run as root.
- The helper accepts only the configured service account's UID over a local Unix socket and caps bundle size at 1 MiB.
- The helper re-reads active/retiring issuer state from the root-owned snapshot on every installation.
- The helper writes only the configured bundle destination and invokes only `nginx -t` and `systemctl reload nginx` with fixed argument vectors.
- The gateway's report remains a device assertion of local reload success. This mechanism is not remote attestation.
- These units are packaging artifacts; the current live ISO does not install or enable them.
