# Verified User-Session Launch Broker

## Status

Partially implemented Phase 3 user-session launch boundary. The repository now contains a versioned IPC protocol, secure per-session listener, unprivileged broker accept loop, broker executable, a backend broker-client primitive, a prototype systemd user unit (not installed), and a logind-backed caller-session resolver. The resolver maps the authenticated caller PID to a logind session and validates UID, active/local state, graphical type, user class, and the standard /run/user/<uid> runtime directory ownership/mode. The broker-client typed request/response path is now called by the context-aware approved application.launch executor. The executor records the verified user, application ID, session ID, and returned PID (or broker failure) in the security audit log. The privileged backend still rejects direct desktop launches; the approved path can route only through the verified session broker. XDG per-session activation is packaged. The broker now monitors its own PID-to-logind-session attribution and logind lifecycle state while running; if the session enters logind closing state or the process is no longer attributed to the same session, the accept loop is stopped and inode-checked listener cleanup runs. The broker remains alive while its session is online but inactive, allowing fast user switching; the backend still routes launches only to a currently active verified session. The broker consumes SIGCHLD through signalfd and reaps all exited application children. The packaged XDG autostart entry runs a root-owned supervisor that restarts a broker after an unexpected nonzero exit with bounded exponential backoff, and stops permanently after the broker reports a clean session shutdown. Real multi-session integration tests remain outstanding. The broker binary proves its own logind session from its PID and binds a distinct socket beneath that session ID.

## Current implementation boundary

**Deployment is intentionally gated.** The broker executable is installed under `/usr/lib/smithos`. CMake installs an XDG autostart desktop entry into `/etc/xdg/autostart`, so each graphical desktop session's own session manager starts a broker process. The broker derives its session from its own PID through logind and ignores environment-supplied session identifiers. A `systemd --user` manager is shared by all sessions of one UID; the prototype user unit therefore remains uninstalled. XDG autostart provides a per-graphical-session launch trigger. Runtime monitoring stops the broker and removes its owned socket when its verified logind session enters closing state or its PID attribution changes. It remains available across temporary inactive/online transitions caused by fast user switching. Unexpected broker exits are retried by the packaged session supervisor with bounded exponential backoff. A clean exit is reserved for confirmed logind session shutdown or loss of the process-to-session assignment; logind monitoring errors and a standalone SIGINT/SIGTERM make the broker exit nonzero so the supervisor retries it. If the supervisor itself receives a shutdown signal, its trap terminates the child and exits without restarting it. Automatic restart and multiple-session operation still require live graphical-session integration verification before enabling desktop launch.

The backend-side client now derives the socket path only from a VerifiedUserSession, checks every session directory and socket owner/mode, authenticates the peer with SO_PEERCRED, requires the administrator-installed broker executable at /usr/lib/smithos/smithos-session-broker, and resolves the peer PID through logind to prove the exact session. Its typed request/response exchange applies bounded socket I/O timeouts, validates the response request ID, and propagates broker exec errors. The approved application.launch executor now revalidates the original requester PID incarnation, resolves that requester's active graphical session, parses only the supported system desktop-entry Exec subset, and sends executable plus argv through the authenticated broker client. Its outcome audit records the application ID, verified session ID, original requester PID and process-start ticks, broker request ID, and the launched PID on success; broker and validation failures are recorded against the same requester incarnation. The direct privileged-daemon launch path remains denied. XDG autostart activation is packaged, and the broker now performs runtime logind-session monitoring with fail-closed shutdown and owned-socket cleanup. Real multi-session end-to-end verification remains outstanding; the prototype systemd user service must not be enabled.


`resolveGraphicalSession()` is now called by the context-aware approved application.launch executor and by the broker client to prove that the authenticated broker PID belongs to the exact requester session. The backend sends the typed request only after approval and identity revalidation. The XDG autostart entry provides a per-session startup trigger and restart supervisor, but the broker may still be unavailable if the desktop session does not process the entry or process attribution fails; multi-session routing has not been validated end to end. Do not enable the prototype service or remove the direct root-launch denial until that lifecycle and its integration tests are complete.

## Security objective

The system backend runs as a privileged system service. It must never execute an AI- or desktop-client-selected program using the backend's root credentials. A desktop process must be created by a broker running with the target desktop user's credentials inside that user's active graphical session.

The broker is a narrow execution boundary, not a general-purpose root-to-user shell.

## Trust boundaries

- The system backend is trusted to authenticate the original D-Bus caller, enforce SmithOS policy, obtain explicit approval where required, and audit the decision.
- The user-session broker is trusted to launch only as its own Unix UID and to apply strict request validation.
- The desktop client, AI model, request arguments, environment variables, desktop-entry contents in user-writable locations, and caller-supplied UID/PID/session identifiers are untrusted.
- The broker must not accept a UID, GID, PID, home directory, session ID, runtime directory, or environment as proof of identity from the request payload.

## Required request flow

1. A desktop client calls the system backend over the system bus.
2. The backend derives the caller's unique D-Bus name, Unix UID, and PID from D-Bus daemon credentials. Missing credentials fail closed.
3. The backend resolves that PID to a logind session and verifies that the session belongs to the derived UID, is local, active, graphical, and has a valid user runtime directory. A client-supplied session identifier is never authoritative.
4. SmithOS policy evaluates the exact launch operation and arguments. The existing explicit-approval flow must bind approval to the caller identity, operation, and canonical typed arguments. No launch request reaches the broker before successful approval.
5. The backend connects to the broker associated with the verified UID using the endpoint `$XDG_RUNTIME_DIR/smithos/sessions/<verified-session-id>/broker.sock`, derived exclusively from the authenticated caller PID and logind. It must not construct a runtime path from an untrusted request field.
6. The broker authenticates the peer using kernel-supplied Unix peer credentials and accepts launch requests only from the privileged backend identity. It does not trust a UID field in the message.
7. The broker validates the complete request again, launches the process as its own UID, and returns a bounded result. It never changes UID to another account and never invokes a shell.
8. The backend records the launch outcome in the audit log and returns the result to the original caller.

## Broker protocol requirements

- Use a local Unix-domain socket with message boundaries (prefer `SOCK_SEQPACKET`) and kernel peer credentials (`SO_PEERCRED`).
- Bound every message, executable path, argument count, individual argument, total argument bytes, and response.
- Reject malformed, truncated, duplicate, unknown-version, and unknown-operation messages.
- Use a versioned, typed protocol. Do not serialize requests as shell command strings.
- Accept only absolute executable paths or a validated desktop application identifier resolved by the broker. Never use `system()`, `popen()`, `/bin/sh -c`, or PATH lookup for privileged-backend-selected commands.
- Build argv and the permitted environment before forking. The child performs only async-signal-safe setup before `execve()`.
- Start with a minimal environment derived from the broker's verified session. Do not inherit environment variables from the system daemon or accept arbitrary environment entries from the caller.
- Close inherited file descriptors, restore an unblocked application signal mask (the broker consumes its own shutdown signals through `signalfd`), set `umask(0077)` for the broker and its children, and establish a controlled working directory.
- Return a PID only after successful exec has been confirmed through a close-on-exec error pipe; a successful fork alone is not launch success.
- Apply per-user rate limits and bounded concurrent launch limits.
- Log broker start/stop and launch failures without logging secrets or full sensitive argument payloads.

## Service and deployment requirements

- Run one broker instance per active graphical logind session, not one per UID. The current activation prototype is an XDG autostart entry launched by each graphical session manager; the broker independently proves its logind session from its PID. Do not substitute a `systemd --user` singleton, because that manager is shared across sessions.
- Install the broker binary under `/usr/lib/smithos` with administrator-controlled ownership and permissions. Install the XDG autostart entry under `/etc/xdg/autostart`; do not install or enable the prototype systemd user unit.
- The broker must verify its effective UID is nonzero and matches the owner of its runtime directory before accepting requests.
- The backend must use logind/session metadata and filesystem ownership checks when locating the broker endpoint. It must reject stale runtime paths and inactive or remote sessions.
- The broker must not expose a system-bus method that lets arbitrary desktop clients bypass the backend's policy and approval workflow.
- Multiple simultaneous sessions for one UID must be handled explicitly; the backend must select only the session proven to belong to the original caller, not simply the first session for that UID.

## Application launch rules

- System desktop entries may be discovered by the system backend, but execution must occur through the verified user's broker.
- User desktop entries must be read and interpreted by the user-owned broker, with bounded no-follow file access. The system backend must not parse user-writable desktop files as root and then execute their contents.
- Desktop Entry `Exec` parsing must follow a deliberately supported grammar. Unsupported quoting, field codes, terminal behavior, DBusActivatable entries, or other unimplemented features must fail closed rather than be approximated unsafely.
- Application IDs must be validated and resolved beneath trusted application directories without path traversal or symlink escape.

## Required tests before enabling launch

### Protocol and peer authentication
- Reject non-root peers, missing peer credentials, malformed packets, oversized packets, unsupported versions, and unknown operations.
- Verify that message-supplied UID/PID/session values cannot change the broker's execution identity.
- Verify that the broker refuses to run as root or under a runtime directory owned by another UID.

### Session selection
- Reject missing, inactive, remote, non-graphical, stale, and ambiguous sessions.
- Reject a caller PID whose logind session UID does not match the D-Bus-derived caller UID.
- Verify correct routing when multiple users and multiple sessions are active.

### Launch behavior
- Verify the launched process has the broker UID/GID and expected session environment, never root.
- Verify argv is preserved exactly and no shell interpretation occurs.
- Verify failed exec is reported as failure rather than returning a child PID.
- Verify inherited descriptors and daemon environment variables do not leak into the child.
- Verify approval is consumed once and the exact approved arguments are the ones sent to the broker.
- Verify launch remains disabled when the broker is unavailable or any identity/session check fails.

## Live deployment verification

Run these checks on a test machine with the broker installed and an active local graphical session. Do not use a production desktop until the checks pass.

1. Install the current build and confirm the installed entry points:
   `sudo cmake --install build`
   `test -x /usr/lib/smithos/smithos-session-broker`
   `test -x /usr/lib/smithos/smithos-session-broker-supervisor`
   `test -f /etc/xdg/autostart/smithos-session-broker.desktop`
2. Log out and back in. Confirm that the graphical session starts one supervisor and one broker:
   `pgrep -a -u "$UID" -f 'smithos-session-broker'`
3. Inspect logind sessions:
   `loginctl list-sessions`
   `loginctl show-session SESSION_ID -p User -p Type -p Active -p Remote -p State -p Leader`
   Confirm the broker socket exists only under the session ID proven by the broker PID:
   `find "/run/user/$UID/smithos/sessions" -type s -name broker.sock -printf '%p %m %u\\n'`
4. Open a second local graphical login for the same UID (for example, a second TTY login without ending the first). Confirm two distinct session IDs and two distinct broker socket paths. Switch between sessions and verify that backend launch requests are routed to the exact active session of the original D-Bus caller, never to the other session.
5. Terminate the broker unexpectedly in the test session. Confirm the supervisor restarts it with backoff and recreates only that session's socket. Then log out of that session and confirm the broker exits cleanly, its socket is removed, and the supervisor does not restart it. Keep the other session active and confirm its broker remains available.
6. Run the logind integration tests while both sessions exist. The same-UID concurrent-session test skips unless it can resolve at least two local graphical sessions.

Record the tested desktop environment, display protocol, logind session IDs, and results for launch routing, restart, and logout cleanup before considering the deployment gate satisfied.

## Enablement gate

Do not remove the existing root-launch denial until all of the following exist: the broker implementation, session-scoped autostart packaging, backend session discovery and routing, peer authentication, exact approval integration, audit integration, and automated integration tests covering the requirements above.
