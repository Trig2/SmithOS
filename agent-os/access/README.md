# Agent OS Access Service v0.1

This directory contains the first executable reference implementation of the Agent OS Access boundary.

## Included

- SQLite-backed workload registry.
- Bounded delegation issuance.
- Execution-time workload, tenant, audience, scope, expiry, operation-count, and policy checks.
- Delegation revocation.
- Tenant-filtered audit events.
- Standard-library unit tests.

## Run tests

From the repository root:

```sh
PYTHONPATH=agent-os/access:agent-os/fleet python3 -m unittest discover -s tests/agent_os/access -v
```

Python 3.10+ is required. No third-party Python package is required.

## Security boundary and limitations

This is an in-process reference service, not a production-ready daemon or remote API.

The caller must construct `ProvisioningContext`, `AuthenticatedUser`, and `WorkloadIdentity` only after authenticating the real principal through a trusted adapter. These dataclasses are not credentials and must never be accepted directly from an untrusted HTTP request or model output.

The injected policy evaluator is mandatory and is called both when issuing a delegation and at execution time. Production integration must connect it to the Agent OS Access/Governance policy engine and fail closed if policy evaluation is unavailable.

This version does not implement cryptographic workload credentials, OIDC verification, peer-credential IPC, network transport, approval UX, tamper-evident audit storage, or multi-process deployment hardening. Do not expose this module directly to an untrusted network. Those capabilities require separate reviewed work.

The database contains security-sensitive identity and audit state. Production deployments must set restrictive filesystem permissions, protect backups, define retention, and evaluate encryption-at-rest requirements.


## Linux systemd daemon integration (experimental)

The systemd integration in `packaging/` runs the Access Service as the dedicated
`agent-os` account and uses `agent-os-access.socket` for socket activation.
The socket unit owns `/run/agent-os/access.sock`; the service receives the
already-listening descriptor from systemd and does not bind, chmod, or unlink it.
The service stores SQLite state under `/var/lib/agent-os/access`.

Install the Python package under `/usr/lib/agent-os/access`, install the units
from `packaging/systemd/` into `/usr/lib/systemd/system/`, install the sysusers
and tmpfiles snippets, and install the example configurations as root-owned
files under `/etc/agent-os/`. Then create the service identity and enable the
socket:

```sh
systemd-sysusers packaging/sysusers.d/agent-os.conf
systemd-tmpfiles --create packaging/tmpfiles.d/agent-os.conf
systemctl daemon-reload
systemctl enable --now agent-os-access.socket
```

Before enabling the socket, replace both example JSON files with deployment
specific values. They must be root-owned regular files and must not be
group/world writable. The peer map binds kernel-reported UIDs to registered
workload identities; the policy file is an exact-match allowlist over principal,
workload, tenant, action, resource type, and resource ID. Missing entries deny.
Only root may edit these files. A workload mapping is not a provisioning
credential and does not itself register a workload in the Access database;
trusted provisioning remains a separate control-plane responsibility.

The socket is accessible only to root and members of `agent-os-clients`.
Membership is an authorization boundary: do not add interactive users or
general-purpose application groups. UID mapping is deliberately fail-closed.
Deployments must allocate a distinct, stable Unix UID per workload identity;
sharing a UID between unrelated workloads collapses their peer identity.

Validate units with:

```sh
systemd-analyze verify packaging/systemd/agent-os-access.socket packaging/systemd/agent-os-access.service
```

This is an experimental Debian/systemd integration, not yet a production
package. It does not yet provide a trusted provisioning CLI/API, workload UID
lifecycle management, policy hot reload, tamper-evident audit sealing,
database migration/backup tooling, or a production service-level integration
test under a real systemd manager. The service must not be exposed over TCP.


## Trusted local administration CLI (experimental)

The `agent-os-admin` command is a root-only maintenance interface. Install
`agent-os/access/bin/agent-os-admin` as `/usr/bin/agent-os-admin` and install
the Python package under `/usr/lib/agent-os/access`. It supports:

- `provision-workload`: register a workload and bind its dedicated Unix UID
  in the root-owned peer map.
- `issue-delegation`: issue a short-lived task-scoped delegation after the
  configured policy evaluator approves every requested operation.
- `revoke-delegation`: revoke a delegation as the local administrator.
- `replace-policy`: validate and atomically replace the exact-scope policy,
  then restart the Access service so the new policy is loaded.
- `list-audit --tenant TENANT`: read tenant-filtered audit events.

Example (run as root):

```sh
agent-os-admin provision-workload --uid 1201 --tenant tenant-example \
  --subject workload:example-tool-runner --type tool_runner --runtime runtime-example

agent-os-admin issue-delegation --principal user:alice --tenant tenant-example \
  --workload workload:example-tool-runner --type tool_runner --runtime runtime-example \
  --task task-123 --audience tool-runner --policy-version policy-1 \
  --action files.read:file:document-123
```

The CLI is deliberately not a network API. It accepts no commands from model
output or ordinary application clients. Root access is the local administrative
trust boundary; protect sudo policy and audit every administrative invocation
at the host level. Workload UIDs must be dedicated, stable, and at least 1000.

**Maintenance constraint:** the current CLI accesses the SQLite database
directly and is not safe to run concurrently with the daemon. Stop both
`agent-os-access.socket` and `agent-os-access.service` before invoking any
command that reads or changes the database, then restore the socket afterwards.
This is an explicit interim limitation, not the final administration design.
A production implementation must move administration onto a separately
authenticated local IPC endpoint and eliminate direct concurrent database
access. The CLI and configuration replacement flow remain experimental.


## Root-authenticated administrative IPC

The daemon now exposes a second, separately permissioned Unix socket at
`/run/agent-os/access-admin.sock`. It is activated by
`agent-os-access-admin.socket`, owned by root, and mode `0600`. The regular
workload socket remains group-scoped and uses the workload peer resolver.
Both descriptors are passed to the same unprivileged daemon using systemd
socket activation and named descriptor metadata; the daemon rejects any
unexpected descriptor count or names.

The administrative protocol authenticates the connecting process with Linux
`SO_PEERCRED` and currently accepts only UID 0. It supports delegation
revocation and tenant-filtered audit inspection. The `agent-os-admin` CLI
routes those operations through this socket, so neither requires stopping the
Access service or opening its SQLite database directly.

Workload provisioning, delegation issuance and policy replacement remain
offline maintenance operations in this iteration. They still require both
socket and service units to be stopped. In particular, the current admin IPC
does not pretend that a caller-supplied human principal is an authenticated
human identity. Delegation issuance over IPC is deferred until a trusted
identity-provider adapter can establish that principal. The administrative
socket is local-only and must never be exposed over TCP.


## OIDC human authentication (reference integration)

The Access package now includes a provider-independent OIDC Authorization Code
client in `agent_os_access.oidc`. It uses a maintained PyJWT implementation
for signature and registered-claim validation; SmithOS does not implement JWT
cryptography itself.

The relying party must configure one exact HTTPS issuer, client ID, registered
HTTPS redirect URI, allowed asymmetric signing algorithms, and a trusted
server-side tenant resolver. The resolver maps the validated issuer/subject
to a SmithOS tenant using enrollment or directory mappings; it must not treat
an arbitrary `tenant_id`, role, group, or privilege claim as authorization.

`begin_login()` creates a one-time state, nonce, and PKCE S256 verifier and
returns an authorization URL plus a transaction object. The caller must store
that transaction server-side, bound to the initiating browser/session, and
supply the callback state to `complete_login()`. The module exchanges the
authorization code with the exact configured redirect URI, validates the
issuer, audience, signature, expiry, not-before, issued-at, nonce, and
authorized-party conditions, and returns an issuer-qualified human subject.
It never returns or persists access or refresh tokens.

Install the verifier dependency with
`python3 -m pip install -r agent-os/access/requirements-oidc.txt`.

This is a protocol integration primitive, not a complete production login
service. The HTTP/API layer must still provide TLS, callback routing, secure
transaction storage, rate limiting, CSRF/session binding, logout and session
revocation. Native clients must use system-browser redirects and platform
credential storage; web clients should use a BFF with Secure, HttpOnly,
SameSite cookies. Authentication does not confer SmithOS roles or permissions.


## Human session service (server-side reference)

`agent_os_access.sessions.SessionService` converts an already validated
`HumanIdentity` from the OIDC adapter into an opaque, server-side session.
It stores only SHA-256 digests of random session and CSRF secrets; raw values
are returned once to the relying party and are not stored in SQLite. Session
records bind the issuer-qualified principal to the server-resolved tenant.
The service supports authentication, expiry, CSRF-protected logout, and
atomic session rotation that revokes the old token before issuing a replacement.

The default absolute session lifetime is eight hours (configurable between
five minutes and seven days). Session storage requires a directory owned by
the service account with no group/world permissions and a regular database
file owned by that account with mode `0600`. Deploy the database beneath a
dedicated private state directory, separate from the workload Access database.
Back up and protect it as identity data; do not put it in a shared temp folder.

The web BFF must place the session token only in a cookie configured with
`Secure`, `HttpOnly`, and `SameSite=Lax` (or stricter where compatible),
set a narrow `Path`, and never expose it to JavaScript. Require the separate
CSRF token on state-changing browser requests, validate `Origin`/CSRF policy
at the HTTP boundary, and clear the cookie on logout. Native clients must
store the opaque token in OS-protected credential storage. Never put session
tokens in URLs, logs, analytics, crash reports, or model context.

This component is not an HTTP server or a complete BFF. It does not implement
browser callback routes, cookie emission, device binding, idle timeout,
refresh-token exchange, federated logout, global sign-out, or role/permission
assignment. A successful session lookup authenticates a principal and tenant;
every operation must still pass Agent OS authorization and delegation policy.


## Browser Identity Gateway (experimental WSGI BFF)

`agent_os_access.gateway.IdentityGateway` provides a minimal WSGI browser
backend-for-frontend. It exposes:

- `GET /auth/login`: starts OIDC Authorization Code + PKCE and sets a short-lived,
  Secure, HttpOnly, SameSite=Lax browser-binding cookie.
- `GET /auth/callback`: consumes the one-time browser-bound transaction,
  validates the OIDC response, creates a server-side session, and sets the
  session and CSRF cookies before redirecting to a fixed local path.
- `GET /auth/session`: returns only the authenticated principal, tenant and
  session expiry.
- `POST /auth/rotate`: requires the exact configured Origin and the CSRF
  header, then rotates both session and CSRF credentials.
- `POST /auth/logout`: requires the exact configured Origin and CSRF header,
  revokes the session and clears both cookies.

The transaction store encrypts the PKCE verifier and nonce using Fernet and a
deployment-provided key; only a digest of state and browser binding are indexed.
Transactions expire after ten minutes and are consumed once. Store the Fernet
key in a secret manager or root-readable secret file; do not commit it or derive
it from public configuration. Use a distinct key per deployment and plan key
rotation with active-transaction invalidation.

The WSGI app requires an HTTPS `public_origin` and a fixed local
`post_login_path`. It emits `__Host-` cookies with Secure and Path=/; the
session cookie is HttpOnly, while the separate CSRF cookie is intentionally
readable by the browser so the frontend can echo it in `X-CSRF-Token`.
The session token must never be exposed to JavaScript. The BFF does not accept
arbitrary redirect destinations and does not implement CORS.

Example construction (inject secrets from the deployment secret manager):

```python
from cryptography.fernet import Fernet
from agent_os_access.gateway import IdentityGateway, OIDCTransactionStore
from agent_os_access.sessions import SessionService

gateway = IdentityGateway(
    oidc_client=oidc_client,
    sessions=SessionService("/var/lib/agent-os/identity/sessions.sqlite3"),
    transactions=OIDCTransactionStore(
        "/var/lib/agent-os/identity/transactions.sqlite3",
        transaction_encryption_key,
    ),
    public_origin="https://console.example.com",
    post_login_path="/console",
)
```

Run behind a trusted TLS-terminating reverse proxy that forwards only validated
requests. Configure proxy header handling explicitly; do not trust arbitrary
client-supplied forwarded headers. Enforce request rate limits at the proxy,
restrict callback access to the expected host, monitor authentication failures,
and protect the session/transaction databases and Fernet key as identity
secrets. The WSGI application itself does not terminate TLS or implement
rate-limiting, account recovery, MFA enrollment, federated logout, idle timeout,
refresh-token lifecycle, global sign-out, or role/permission assignment.
Production rollout requires a deployment-specific threat model, reverse-proxy
configuration review, operational monitoring, and external security testing.


## Packaged Identity Gateway service (experimental Debian integration)

The browser gateway now has a WSGI application factory at
`agent_os_access.wsgi:application` and a Gunicorn runtime dependency set in
`requirements-gateway.txt`. The factory reads a root-owned JSON configuration,
a root-owned local enrollment map, and two systemd credentials. It does not
accept tenant, group, or role assignments from identity-provider claims.
Tenant membership is an explicit mapping from the validated
`issuer|subject` pair to a SmithOS tenant ID.

The systemd unit is
`packaging/systemd/smithos-identity-gateway.service`. It runs under the
unprivileged `smithos-identity` account, uses a separate state directory
`/var/lib/smithos-identity`, and exposes a Unix socket at
`/run/smithos-identity/gateway.sock` for a local Nginx reverse proxy. The
socket is group-accessible to `www-data`; do not grant that group any Agent OS
Access-daemon or administrative socket permissions. The gateway has no Linux
capabilities and cannot access the Agent OS Access database.

### Debian installation outline

Install the Python package and its dependencies into the dedicated application
path using the repository's controlled packaging process:

```sh
install -d -o root -g root -m 0755 /usr/lib/agent-os/access
python3 -m pip install --target /usr/lib/agent-os/access \
  -r agent-os/access/requirements-gateway.txt
install -d -o root -g smithos-identity -m 0750 /etc/smithos-identity
install -o root -g smithos-identity -m 0640 \
  packaging/config/smithos-identity-gateway.example.json \
  /etc/smithos-identity/gateway.json
install -o root -g smithos-identity -m 0640 \
  packaging/config/smithos-identity-tenant-map.example.json \
  /etc/smithos-identity/tenant-map.json
```

Edit both JSON files for the deployment. The tenant map must contain only
subjects explicitly enrolled by the enterprise. An unmapped subject is denied.
Register the exact redirect URI at the identity provider; it must match
`redirect_uri` in the gateway configuration.

Create secret files outside the repository. Generate a unique Fernet key with
the installed cryptography package and obtain the confidential client secret
from the identity provider. Store the key and client secret in
`/etc/smithos-identity/transaction-fernet.key` and
`/etc/smithos-identity/oidc-client-secret`, respectively, both owned by
root:root with mode `0600`. Never place either value in the JSON files,
environment variables, command-line arguments, source control, or logs.
Systemd transfers them to the service through its credential mechanism.

Install the service account and directory rules, then enable the service:

```sh
systemd-sysusers packaging/sysusers.d/smithos-identity.conf
systemd-tmpfiles --create packaging/tmpfiles.d/smithos-identity.conf
install -o root -g root -m 0644 \
  packaging/systemd/smithos-identity-gateway.service \
  /usr/lib/systemd/system/smithos-identity-gateway.service
systemctl daemon-reload
systemctl enable --now smithos-identity-gateway.service
```

Include `packaging/nginx/smithos-identity-gateway.conf` inside the exact
TLS-enabled Nginx virtual host for the configured public origin. Configure the
certificate, exact `server_name`, TLS policy, and request rate limits in that
virtual host. Do not expose Gunicorn's Unix socket or replace it with a public
TCP listener. Validate the Nginx configuration before reload. The gateway
expects the proxy to preserve the browser's Origin header and to reject
unexpected hostnames.

The `GET /healthz` endpoint is a minimal liveness check; it does not prove that
the IdP, database, or tenant enrollment is available. Structured JSON audit
events for login initiation/completion, rotation, logout, and denied requests
are written to the service journal. These events intentionally omit tokens,
authorization codes, state, cookies, raw claims, and subject identifiers.

This packaging is an integration scaffold, not a signed Debian package or a
complete production deployment. It does not configure Nginx TLS certificates,
automatically provision secrets, enroll tenants, provide MFA, implement
refresh-token rotation or federated logout, or replace an enterprise secret
manager. Production release requires a deployment-specific threat model,
secret backup/rotation procedures, log retention and alerting, reverse-proxy
review, and external security testing.



## SmithOS tenant-scoped identity authorization (RBAC reference)

`agent_os_access.identity.IdentityAuthorizationService` is the first
SmithOS-owned authorization directory layered above OIDC authentication and
opaque human sessions. It stores tenant-scoped principal enrollment, roles,
exact permission grants, expiring role assignments, principal disablement,
and an authorization audit trail in a separate SQLite database.

The core model is deliberately small:

- A principal is identified by the issuer-qualified OIDC principal ID and is
  enrolled independently in a SmithOS tenant.
- Roles are created inside one tenant. A role cannot be assigned across tenants.
- Permissions are exact strings such as `documents.read` or
  `identity.roles.manage`; there are no wildcard grants or implicit role
  inheritance.
- Role assignments can expire after a bounded period and can be explicitly
  revoked.
- Disabled principals are denied. Disabling a principal revokes all active
  role assignments; re-enabling the principal does not restore them.
- Every authorization decision and identity-administration mutation is
  recorded in tenant-scoped audit data.

The service fails closed when the injected `admin_authorizer` is missing,
denies a management request, or raises an error. This callback must be supplied
by a trusted integration that authenticates the administrator and verifies
the requested management permission using server-side state. The
`AdminContext` object is an internal trusted context, not a credential:
never construct it from HTTP JSON, browser headers, model output, or an
unvalidated token claim. Initial bootstrap and recovery of the first tenant
administrator must be performed through a separately authenticated local
administrative trust boundary.

Example:

```python
from agent_os_access.identity import AdminContext, IdentityAuthorizationService

service = IdentityAuthorizationService(
    "/var/lib/smithos-identity/authorization.sqlite3",
    admin_authorizer=trusted_admin_authorizer,
)
admin = AdminContext(
    principal_id="https://id.example.com|admin-subject",
    tenant_id="tenant-example",
    authenticated_at=trusted_authentication_time,
)
service.register_principal(admin, "https://id.example.com|user-subject")
service.create_role(admin, "document-reader", "Document reader")
service.grant_permission(admin, "document-reader", "documents.read")
service.assign_role(admin, "https://id.example.com|user-subject", "document-reader")

decision = service.authorize(
    tenant_id="tenant-example",
    principal_id="https://id.example.com|user-subject",
    permission="documents.read",
)
if not decision.allowed:
    raise PermissionError(decision.reason)
```

The authorization call must receive principal and tenant values from a
validated server-side session or service identity, never from request body
fields. The resource-owning service must additionally check resource ownership,
resource-level policy, current Agent OS Governance rules, delegation scope,
approval requirements, and execution-time conditions. This RBAC layer is a
coarse permission gate, not a substitute for resource authorization.

This is a reference library, not yet a remote identity-management API or
production directory. It does not implement SCIM provisioning, group sync,
MFA/step-up, passkeys, directory federation, session-wide revocation on
disablement, delegated administration UI, role catalog governance, policy
versioning, audit sealing/export, backup/restore, or distributed cache
invalidation. The current gateway does not yet invoke this service directly.
Those are explicit integration and release gates. Keep the authorization
database private to the identity service; do not expose SQLite or this Python
object over the network.


## Enforcing RBAC at WSGI resource boundaries

The optional `agent_os_access.authorization.IdentityAuthorizationMiddleware`
adapter connects the opaque human-session store to the SmithOS RBAC decision
engine. It is intended to wrap a resource API WSGI application, not to replace
resource-level authorization.

Configure an exact method/path permission map at application construction:

```python
from agent_os_access.authorization import IdentityAuthorizationMiddleware

protected_api = IdentityAuthorizationMiddleware(
    resource_wsgi_app,
    sessions=session_service,
    identity=identity_authorization_service,
    routes={
        ("GET", "/api/documents"): "documents.read",
        ("POST", "/api/documents"): "documents.create",
        ("DELETE", "/api/documents"): "documents.delete",
    },
)
```

Every request under `/api/` is denied unless its exact method and path are
present in the route map. A protected request must present a valid opaque
SmithOS session cookie. The middleware derives the principal and tenant only
from the server-side session record, evaluates the required SmithOS permission,
and denies if authentication, authorization storage, or policy evaluation
fails. It never trusts tenant or principal identifiers from request parameters.

After a successful decision, the downstream WSGI application receives the
validated session and decision in `environ` under
`smithos.identity.session` and `smithos.identity.authorization`. These are
in-process trusted objects, not values to serialize into client-controlled
headers. The resource handler must still enforce object ownership, resource
scoping, contextual policy, Agent OS Governance rules, workload delegation,
approval, and execution-time checks.

The middleware is a library adapter, not yet enabled in the packaged
Identity Gateway service or any Agent OS resource API. Each service must
explicitly instantiate it with its own trusted database paths and exact route
map. Do not share the identity SQLite file over a network filesystem or let
untrusted processes modify the route map.


## Principal disablement and global session revocation

The `agent_os_access.lifecycle.IdentityLifecycleService` coordinates
administrator-authorized principal status changes with the opaque human-session
store. Use this trusted service for account disablement rather than calling the
RBAC and session stores independently:

```python
from agent_os_access.lifecycle import IdentityLifecycleService

lifecycle = IdentityLifecycleService(identity_service, session_service)
revoked_count = lifecycle.set_principal_status(
    trusted_admin_context,
    "https://idp.example|user-subject",
    "disabled",
)
```

The identity service first performs its existing trusted administrator
authorization, disables the tenant-local principal, revokes active role
assignments, and writes its identity audit event. The lifecycle service then
revokes all active sessions matching both that tenant and principal. The
operation is tenant-scoped; a matching principal identifier in another tenant
is not affected.

The two stores are separate SQLite databases, so this is not a distributed
atomic transaction. The ordering is intentional: once the principal is
disabled, RBAC denies protected resource requests even if the subsequent
session-store operation fails. Operators must treat a session-revocation
failure as an operational security alert and retry/reconcile it. Re-enabling
the principal does not restore role assignments or previously revoked sessions;
an administrator must explicitly assign roles again and the user must
authenticate again.

This is a local service-layer integration, not yet a remote administrator API,
SCIM endpoint, or directory synchronization agent. Only trusted server-side
administration code may call it; never expose the operation directly to
browser-controlled request data.


## Enterprise identity management API (experimental WSGI adapter)

The `agent_os_access.management.IdentityManagementAPI` module provides a
session-authenticated JSON management surface at
`/admin/identity/v1`. It derives the administrator principal and tenant
exclusively from the opaque server-side SmithOS session. It does not accept
client-supplied tenant IDs, administrator IDs, roles, or permission claims.

The adapter exposes these operations:

| Request | Operation | Required SmithOS permission |
|---|---|---|
| GET `?resource=principals` | List tenant principals | `identity.principals.read` |
| GET `?resource=roles` | List tenant roles and exact grants | `identity.roles.read` |
| GET `?resource=audit` | Read tenant identity audit | `identity.audit.read` |
| POST `principal.register` | Enroll principal in current tenant | `identity.principals.manage` |
| POST `principal.status` | Activate/disable principal | `identity.principals.manage` |
| POST `role.create` | Create tenant role | `identity.roles.manage` |
| POST `role.permission.grant` / `role.permission.revoke` | Change exact permission grants | `identity.roles.manage` |
| POST `role.assign` / `role.revoke` | Assign/revoke tenant role | `identity.assignments.manage` |

Every POST requires the exact configured HTTPS Origin and the session's
CSRF token in `X-CSRF-Token`. Request bodies are bounded to 16 KiB, must be
JSON objects, reject duplicate keys, and reject unexpected fields. Responses
are non-cacheable and use generic authorization errors. The adapter delegates
each management operation to the identity service, which performs its own
trusted administrator authorization and tenant-scoped audit.

Example construction:

```python
from agent_os_access.management import IdentityManagementAPI
from agent_os_access.lifecycle import IdentityLifecycleService

management_api = IdentityManagementAPI(
    sessions=session_service,
    identity=identity_service,
    lifecycle=IdentityLifecycleService(identity_service, session_service),
    public_origin="https://console.example.com",
)
```

Mount this WSGI application only behind the trusted TLS-terminating reverse
proxy and the same secure session-cookie boundary as the browser gateway.
The injected `identity_service.admin_authorizer` is the final permission
authority and must be backed by trusted server-side policy; it must not
authorize an administrator based on identity-provider role claims or request
body values. The example API is a reference adapter and is not yet mounted by
the packaged gateway service or exposed by a production management console.
Production deployment still requires an explicit administrator bootstrap,
step-up/MFA policy for sensitive changes, rate limits, operational monitoring,
audit export/sealing, and external security review.


## SCIM 2.0 User provisioning (experimental)

The `agent_os_access.scim.SCIMUserAPI` adapter provides a bounded SCIM 2.0
User resource surface at `/scim/v2/Users` and `/scim/v2/Users/{id}`.
The initial implementation supports:

- Bearer-authenticated, tenant-scoped User collection listing and retrieval.
- User creation using a stable `externalId` and immutable `userName`.
- Full User replacement for supported attributes.
- SCIM PATCH replacement of the boolean `active` attribute.
- DELETE as account deactivation, routed through
  `IdentityLifecycleService` so active SmithOS sessions are revoked.
- Bounded pagination, 16 KiB request bodies, duplicate JSON-key rejection,
  generic SCIM error responses, and non-cacheable responses.

SCIM bearer secrets are generated through the trusted local
`SCIMCredentialStore.issue(tenant_id, scopes)` provisioning interface and
returned once. Only SHA-256 token digests are stored. Credentials are tenant
bound, support the exact `scim.read` and `scim.write` scopes, and can be
revoked through the trusted local `revoke(token)` method. Do not expose token
issuance or revocation to SCIM clients or AI agents. Deliver credentials to
the enterprise IdP using an approved secret-management channel, and rotate
them on a defined schedule.

The identity service's trusted `admin_authorizer` must explicitly recognize
the configured SCIM service principal (default `scim-provisioner`) and allow
only the minimum operations required by provisioning, including
`identity.principals.manage`. The SCIM adapter never accepts tenant IDs,
SmithOS roles, or permission grants from the request. A tenant is selected
solely by the validated bearer credential. Provider group claims are not
interpreted as SmithOS roles; no group-to-role mapping is enabled in this
initial implementation.

The SCIM credential/resource database is separate from the RBAC database and
must be stored in a private directory owned by the identity service account.
The two databases do not share a distributed transaction. For example, a
failure after principal enrollment but before the SCIM resource mapping is
committed can leave an enrolled principal requiring operator reconciliation.
Monitor provisioning failures and reconcile them before retrying.

This is an experimental SCIM User adapter, not yet mounted by the packaged
Identity Gateway service. It does not yet implement SCIM Group resources,
filter expressions, bulk operations, PATCH of arbitrary attributes, ETags,
service-provider configuration/discovery endpoints, IdP-specific
deprovisioning semantics, or automated group-to-role mapping. Production
deployment requires a documented tenant bootstrap and credential rotation
process, reverse-proxy rate limits, monitoring, audit export/sealing, a
provider interoperability test plan, and external security review.


## SCIM 2.0 Group provisioning and explicit role mappings (experimental)

The SCIM adapter also provides a separate `SCIMGroupAPI` for Group collection
listing, retrieval, creation, full membership replacement, and deletion at
`/scim/v2/Groups`. Group members must reference User resource IDs belonging
to the same tenant. Membership is bounded to 500 members per request.

Optional group-to-role mappings are supplied only through deployment-owned
constructor configuration, for example
`{"engineering": "engineering-role-id"}`. The left side is an exact SCIM
Group `displayName`; the right side must identify a role already created in
the tenant's SmithOS RBAC store. A group payload cannot name a SmithOS role,
permission, or tenant. Unmapped groups are inert and do not grant permissions.
The trusted SCIM service principal must be explicitly authorized for
`identity.assignments.manage` when mappings are enabled. Role creation and
permission grants remain separate administrator-controlled operations.

When a mapped group's membership changes, the adapter revokes the mapped role
from removed users and assigns it to newly added users. Deleting a mapped group
revokes its mapped role from all current members. Group membership persistence
and RBAC role assignment are separate SQLite transactions; a failure between
them can temporarily produce a mismatch and requires reconciliation. Do not
enable mappings in production until operational reconciliation, audit
monitoring, provider interoperability tests, and an administrator-owned
mapping change process are in place.

This remains an experimental subset: SCIM Group PATCH, filtering, bulk
operations, ETags, group displayName changes, and discovery endpoints are not
implemented. Mapping changes are intentionally not accepted from IdP payloads.


## SCIM discovery and filtering (experimental)

The discovery adapter exposes unauthenticated read-only endpoints at
`/scim/v2/ServiceProviderConfig`, `/scim/v2/Schemas`, and
`/scim/v2/ResourceTypes`. These advertise the implemented User and Group
resources, bearer-token authentication, bounded filtering, and unsupported
features such as bulk operations, PATCH discovery, sorting, and ETags.

User and Group collection listing now supports a deliberately small SCIM
filter subset: exact `eq` comparisons for `userName`, `externalId`,
`displayName`, and boolean `active` on Users; and `externalId` and
`displayName` on Groups. Filters are parsed against a fixed allowlist and
translated to parameterized SQL predicates. Unsupported operators, attributes,
or malformed filters return SCIM `invalidFilter` errors. Pagination remains
bounded to 200 results per page.

This is not full SCIM filter grammar. Logical operators, presence, comparison
operators, value paths, sorting, attribute projection, and filter escaping
beyond the supported exact equality form are not implemented. Provider
interoperability testing is still required before making compatibility claims.


## SCIM integration in the packaged Identity Gateway

The packaged WSGI application now routes `/scim/v2/Users` and
`/scim/v2/Groups` to the tenant-scoped SCIM adapters and routes the three
read-only discovery endpoints to `SCIMDiscoveryAPI`. Browser OIDC/BFF routes
continue to be handled by `IdentityGateway`; the SCIM paths do not share the
browser session cookie as an authentication mechanism.

SCIM is opt-in in the root-owned gateway configuration:

    "scim": {
      "enabled": true,
      "tenant_id": "example-tenant",
      "service_principal_id": "scim-provisioner",
      "role_mappings": {}
    }

The gateway reads the bearer secret from the systemd credential named
`scim-bearer-token`. Provision it at
`/etc/smithos-identity/scim-bearer-token` with root ownership and mode 0600;
systemd exposes it only through its credential directory. The secret must use
the `sos_scim_` prefix followed by at least 32 URL-safe characters. The
credential database stores only its SHA-256 digest. On service startup, the
configured token is registered idempotently; replacing it revokes the prior
active SCIM credential for that tenant. The packaged gateway currently
supports one deployment-managed SCIM credential per configured tenant.

The SCIM identity/RBAC database is stored in the gateway's private
`StateDirectory`. The built-in SCIM service principal is authorized only for
`identity.principals.manage` and `identity.assignments.manage`, and only
within the configured tenant. Group-to-role mappings remain deployment-owned
configuration and may refer only to pre-created roles. SCIM is disabled by
default; no SCIM route is mounted until `enabled` is explicitly true.

Operational requirements:
- Generate and deliver the SCIM bearer secret through an approved secret
  management process; never place it in the JSON configuration or source tree.
- Restart the gateway after changing the SCIM credential or mapping config.
- Protect the tenant's SCIM endpoint with network controls and reverse-proxy
  request rate limits. The WSGI adapter enforces request-size bounds but does
  not implement its own rate limiter.
- Treat SCIM provisioning as a privileged tenant integration. Do not expose
  SCIM credentials to Agent Smith, browser JavaScript, or untrusted clients.
- Monitor SCIM failures and reconcile user/group state with the identity
  provider. SCIM resource writes and RBAC operations still span separate
  SQLite transactions.


## SCIM PATCH and provider conformance boundary

The SCIM User and Group adapters support bounded RFC 7644 PATCH requests
using the PatchOp schema, with one to twenty operations per request. The
implemented User attribute paths are `active` and `displayName`; the
implemented Group paths are `displayName` and `members`, including
member removal using `members[value eq "resource-id"]`. Unsupported
attributes, path expressions, operation forms, and oversized operation lists
are rejected rather than interpreted permissively.

Group membership and display-name updates are committed atomically in the
SCIM database after tenant-local user validation. Role reconciliation then
uses only deployment-owned exact group-to-role mappings. If the separate RBAC
database is unavailable after the SCIM transaction commits, the request fails
closed and operators must reconcile the group membership and role assignment
state. The two databases are not a distributed transaction.

The regression suite covers:
- Multiple User PATCH operations and rejection without partial User changes.
- Group member add/remove and mapped-role reconciliation.
- Group display-name changes and revocation of the former mapping.
- Tenant-scoped Group equality filters and bounded pagination.
- Malformed pagination values returning a client error.

These tests establish SmithOS behavior against selected SCIM request shapes;
they are not a certification or an interoperability claim for Microsoft Entra
ID, Okta, or another identity provider. Provider compatibility requires
versioned test tenants, end-to-end provisioning runs, documented attribute
mapping, and verification of each provider's actual request sequences,
retry behavior, and deprovisioning semantics. Do not advertise provider
certification until those tests have been completed.


## Enterprise Device & Fleet Gateway (experimental)

The optional Fleet API is enabled with the root-owned Gateway configuration:

```json
"fleet": { "enabled": true }
```

Install the Fleet Python package under `/usr/lib/agent-os/fleet` and the Gateway
package under `/usr/lib/agent-os/access`. The Gateway systemd unit sets both
paths in `PYTHONPATH`. The example Nginx configuration forwards
`/fleet/v1/` enrollment and `/api/admin/fleet/` administration requests over
the private Unix socket.

Fleet admin routes are protected by the existing Identity Authorization
Middleware and exact RBAC permissions:
- `fleet.devices.read`
- `fleet.devices.enroll`
- `fleet.devices.manage`

Administrative write requests additionally require the exact configured
HTTPS Origin and the session-bound CSRF token in `X-CSRF-Token`. Enrollment
challenge/completion endpoints require possession of a one-time enrollment
grant. The grant is returned only once by the administrative API.

The Fleet service remains an in-process reference implementation. The current
Gateway does not issue device certificates and does not expose inventory
ingestion, because a production certificate verifier/mTLS adapter is not yet
available. Do not treat a client-provided device ID or an enrollment grant as
proof of device identity after enrollment.
