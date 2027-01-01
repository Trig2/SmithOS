# Agent OS Access daemon (systemd / Debian)

This package turns the Access Service and Linux peer-authenticated IPC endpoint into a
systemd-managed process. It is intentionally Debian/systemd-specific.

## Runtime layout

- Socket: `/run/agent-os/access.sock`, created and owned by systemd.
- State: `/var/lib/agent-os-access/access.db`, private to the `agent-os` service user.
- Configuration: `/etc/agent-os/access-daemon.json`, root-owned and not group/world writable.
- Service account: `agent-os`; socket clients need membership in `agent-os-ipc`.

Install the Python package under `/usr/lib/agent-os/access`, install the unit files
under `/usr/lib/systemd/system`, and install sysusers/tmpfiles definitions using
the Debian package integration. Enable `agent-os-access.socket`; systemd starts
the service on first connection and owns the listening socket across daemon restarts.

## Configuration and trust model

Start from `access-daemon.example.json`. Copy it to `/etc/agent-os/access-daemon.json`,
replace the example values, and ensure root ownership and mode 0640 or stricter.
Every peer UID must be unique; the configured GID must also match the kernel-reported peer GID. The kernel supplies PID/UID/GID through SO_PEERCRED;
the request body cannot assert identity. The current resolver maps UID to a configured
workload and deliberately denies unknown UIDs.

The policy list is an exact-match, default-deny execution policy. It is a bootstrap
adapter, not the final Agent OS Governance policy engine. The daemon does not expose
workload registration or delegation issuance over this socket. Those operations
must be performed by a separate authenticated management adapter; never add them
to the untrusted client protocol.

**Important limitation:** Unix peer credentials prove the connecting process's
UID/GID/PID, not a unique logical workload. A UID mapping is safe only where each
workload has a dedicated OS identity or where the host independently enforces the
process-to-workload binding. Do not map several mutually untrusted workloads to
one shared UID. PID is available for future lifecycle-aware resolution but is not
treated as a stable identity here.

## Activation and restart behavior

The service requires exactly one systemd-activated AF_UNIX stream listener in FD 3.
The daemon adopts that descriptor without rebinding or unlinking the socket path.
SQLite state lives under the persistent StateDirectory, so delegation and replay
state survive service restarts. A systemd socket unit keeps accepting connections
while the service restarts.

## Validation

Run from the repository root:

```sh
PYTHONPATH=agent-os/access python3 -m unittest discover -s tests/agent_os/access -v
PYTHONPATH=agent-os/access python3 -m unittest discover -s tests/agent_os/daemon -v
```

The integration tests use a real Linux AF_UNIX listening socket to exercise the
same inherited-descriptor path used by systemd. They do not replace a full Debian
package install, systemd boot test, AppArmor profile, or production security review.
