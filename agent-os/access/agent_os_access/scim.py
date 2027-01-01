"""Tenant-scoped SCIM 2.0 User provisioning adapter.

This adapter intentionally supports the SCIM User resource only. SCIM credentials
are opaque bearer secrets stored as SHA-256 digests; group-to-role mapping is not
implicit and is handled by a separately configured policy integration.
"""
from __future__ import annotations

from http import HTTPStatus
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
import uuid
from typing import Callable
from urllib.parse import parse_qs

from .identity import AdminContext, IdentityAuthorizationError, IdentityAuthorizationService
from .lifecycle import IdentityLifecycleService

_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
_MAX_BODY = 16 * 1024
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@|/-]{0,254}$")


class SCIMError(Exception):
    def __init__(self, status: int, scim_type: str, detail: str):
        super().__init__(detail)
        self.status = status
        self.scim_type = scim_type
        self.detail = detail


_FILTER = re.compile(r'^(userName|externalId|displayName|active) eq (?:"([^"]*)"|(true|false))$', re.IGNORECASE)


def _parse_filter(value, allowed):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 512:
        raise SCIMError(400, "invalidFilter", "Unsupported SCIM filter")
    match = _FILTER.fullmatch(value.strip())
    if match is None or match.group(1).lower() not in allowed:
        raise SCIMError(400, "invalidFilter", "Only exact attribute equality filters are supported")
    attribute = match.group(1).lower()
    raw = match.group(2) if match.group(2) is not None else match.group(3)
    if attribute == "active":
        parsed = 1 if raw.lower() == "true" else 0
    else:
        parsed = raw
    return attribute, parsed


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


class SCIMCredentialStore:
    """Private SQLite store for tenant-scoped SCIM bearer credentials/resources."""

    def __init__(self, database: str | Path, *, clock: Callable[[], float] = time.time):
        self.database = str(database)
        self.clock = clock
        path = Path(database)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise SCIMError(503, "invalidValue", "SCIM state directory must be private")
        if path.is_symlink():
            raise SCIMError(503, "invalidValue", "SCIM database must not be a symlink")
        existed = path.exists()
        if existed:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise SCIMError(503, "invalidValue", "SCIM database must be private")
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS scim_credentials (
                    token_digest TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS scim_users (
                    resource_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    user_name TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0,1)),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(tenant_id, external_id),
                    UNIQUE(tenant_id, user_name)
                );
                CREATE INDEX IF NOT EXISTS idx_scim_users_tenant
                  ON scim_users(tenant_id, user_name);
                CREATE TABLE IF NOT EXISTS scim_groups (
                    resource_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(tenant_id, external_id),
                    UNIQUE(tenant_id, display_name)
                );
                CREATE TABLE IF NOT EXISTS scim_group_members (
                    tenant_id TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    PRIMARY KEY(tenant_id, group_id, user_id),
                    FOREIGN KEY(group_id) REFERENCES scim_groups(resource_id) ON DELETE CASCADE,
                    FOREIGN KEY(user_id) REFERENCES scim_users(resource_id) ON DELETE CASCADE
                );
            """)
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=5.0, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def provision(self, token: str, tenant_id: str, scopes=("scim.read", "scim.write")) -> None:
        """Register a deployment-injected bearer secret without storing it."""
        if not isinstance(token, str) or not re.fullmatch(r"sos_scim_[A-Za-z0-9_-]{32,128}", token):
            raise ValueError("invalid_scim_token")
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        if not isinstance(scopes, (tuple, list)) or not scopes or any(
            scope not in ("scim.read", "scim.write") for scope in scopes
        ):
            raise ValueError("invalid_scim_scopes")
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        scope_value = " ".join(sorted(set(scopes)))
        with self._connect() as db:
            row = db.execute(
                "SELECT tenant_id,scopes,revoked_at FROM scim_credentials WHERE token_digest=?",
                (digest,),
            ).fetchone()
            if row is not None:
                if row["tenant_id"] != tenant_id or row["scopes"] != scope_value or row["revoked_at"] is not None:
                    raise ValueError("scim_credential_conflict")
                return
            # The packaged gateway currently accepts one deployment-managed
            # credential per configured tenant. Replacing it revokes the old one.
            db.execute(
                "UPDATE scim_credentials SET revoked_at=? WHERE tenant_id=? AND revoked_at IS NULL",
                (int(self.clock()), tenant_id),
            )
            db.execute(
                "INSERT INTO scim_credentials VALUES (?,?,?,?,NULL)",
                (digest, tenant_id, scope_value, int(self.clock())),
            )

    def issue(self, tenant_id: str, scopes=("scim.read", "scim.write")) -> str:
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        if not isinstance(scopes, (tuple, list)) or not scopes or any(
            scope not in ("scim.read", "scim.write") for scope in scopes
        ):
            raise ValueError("invalid_scim_scopes")
        token = "sos_scim_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._connect() as db:
            db.execute(
                "INSERT INTO scim_credentials VALUES (?,?,?,?,NULL)",
                (digest, tenant_id, " ".join(sorted(set(scopes))), int(self.clock())),
            )
        return token

    def revoke(self, token: str) -> bool:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as db:
            changed = db.execute(
                "UPDATE scim_credentials SET revoked_at=? WHERE token_digest=? AND revoked_at IS NULL",
                (int(self.clock()), digest),
            ).rowcount
        return changed == 1

    def authenticate(self, token: str, scope: str):
        if not isinstance(token, str) or not token or len(token) > 256:
            raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as db:
            row = db.execute(
                "SELECT tenant_id,scopes FROM scim_credentials WHERE token_digest=? AND revoked_at IS NULL",
                (digest,),
            ).fetchone()
        if row is None or scope not in row["scopes"].split():
            raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
        return row["tenant_id"]

    def create_user(self, tenant_id, external_id, user_name, display_name, active):
        now = int(self.clock())
        resource_id = str(uuid.uuid4())
        with self._connect() as db:
            db.execute(
                """INSERT INTO scim_users
                VALUES (?,?,?,?,?,?,?,?)""",
                (resource_id, tenant_id, external_id, user_name, display_name,
                 int(active), now, now),
            )
        return resource_id

    def get_user(self, tenant_id, resource_id):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM scim_users WHERE tenant_id=? AND resource_id=?",
                (tenant_id, resource_id),
            ).fetchone()
        return dict(row) if row else None

    def get_by_external(self, tenant_id, external_id):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM scim_users WHERE tenant_id=? AND external_id=?",
                (tenant_id, external_id),
            ).fetchone()
        return dict(row) if row else None

    def update_user(self, tenant_id, resource_id, user_name, display_name, active):
        with self._connect() as db:
            changed = db.execute(
                """UPDATE scim_users SET user_name=?,display_name=?,active=?,updated_at=?
                WHERE tenant_id=? AND resource_id=?""",
                (user_name, display_name, int(active), int(self.clock()), tenant_id, resource_id),
            ).rowcount
        return changed == 1

    def list_users(self, tenant_id, start, count, filter_spec=None):
        columns = {"username": "user_name", "externalid": "external_id",
                   "displayname": "display_name", "active": "active"}
        clause, params = "tenant_id=?", [tenant_id]
        if filter_spec:
            attribute, value = filter_spec
            clause += " AND " + columns[attribute] + "=?"
            params.append(value)
        with self._connect() as db:
            rows = db.execute(
                f"SELECT * FROM scim_users WHERE {clause} ORDER BY user_name LIMIT ? OFFSET ?",
                (*params, count, start - 1),
            ).fetchall()
            total = db.execute(
                f"SELECT COUNT(*) FROM scim_users WHERE {clause}", tuple(params)
            ).fetchone()[0]
        return tuple(dict(row) for row in rows), total


class SCIMUserAPI:
    """SCIM 2.0 User endpoints mounted at /scim/v2/Users."""

    def __init__(
        self,
        credentials: SCIMCredentialStore,
        identity: IdentityAuthorizationService,
        lifecycle: IdentityLifecycleService,
        *,
        service_principal_id: str = "scim-provisioner",
    ):
        if not isinstance(credentials, SCIMCredentialStore):
            raise ValueError("SCIM credential store required")
        if not isinstance(identity, IdentityAuthorizationService):
            raise ValueError("identity service required")
        if not isinstance(lifecycle, IdentityLifecycleService):
            raise ValueError("identity lifecycle service required")
        if not _ID.fullmatch(service_principal_id):
            raise ValueError("invalid SCIM service principal")
        self.credentials = credentials
        self.identity = identity
        self.lifecycle = lifecycle
        self.service_principal_id = service_principal_id

    @staticmethod
    def _response(start_response, status, body, headers=()):
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        start_response(f"{status} {HTTPStatus(status).phrase}", [
            ("Content-Type", "application/scim+json; charset=utf-8"),
            ("Content-Length", str(len(payload))),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
            *headers,
        ])
        return [payload]

    @staticmethod
    def _error(start_response, error):
        body = {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": str(error.status),
            "scimType": error.scim_type,
            "detail": error.detail,
        }
        headers = [("WWW-Authenticate", 'Bearer realm="smithos-scim"')] if error.status == 401 else []
        return SCIMUserAPI._response(start_response, error.status, body, headers)

    @staticmethod
    def _body(environ):
        length = environ.get("CONTENT_LENGTH", "")
        if not length or not length.isdigit():
            raise SCIMError(400, "invalidSyntax", "A valid Content-Length is required")
        size = int(length)
        if size > _MAX_BODY:
            raise SCIMError(413, "tooLarge", "SCIM request body exceeds 16 KiB")
        raw = environ["wsgi.input"].read(size)
        if len(raw) != size:
            raise SCIMError(400, "invalidSyntax", "Incomplete request body")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise SCIMError(400, "invalidSyntax", "Invalid SCIM JSON") from exc
        if not isinstance(value, dict):
            raise SCIMError(400, "invalidSyntax", "SCIM object required")
        return value

    @staticmethod
    def _user_fields(body, *, partial=False):
        allowed = {"schemas", "externalId", "userName", "displayName", "active", "name", "meta", "id"}
        if set(body) - allowed:
            raise SCIMError(400, "invalidSyntax", "Unsupported SCIM User attribute")
        if not partial and body.get("schemas") != [_USER_SCHEMA]:
            raise SCIMError(400, "invalidSyntax", "SCIM User schema is required")
        external_id = body.get("externalId")
        user_name = body.get("userName")
        display_name = body.get("displayName", user_name)
        active = body.get("active", True)
        if not isinstance(external_id, str) or not _ID.fullmatch(external_id):
            raise SCIMError(400, "invalidValue", "externalId must be a bounded SmithOS identifier")
        if not isinstance(user_name, str) or not _ID.fullmatch(user_name):
            raise SCIMError(400, "invalidValue", "userName must be a bounded SmithOS identifier")
        if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 256:
            raise SCIMError(400, "invalidValue", "displayName is invalid")
        if type(active) is not bool:
            raise SCIMError(400, "invalidValue", "active must be boolean")
        return external_id, user_name, display_name.strip(), active

    @staticmethod
    def _resource(row):
        return {
            "schemas": [_USER_SCHEMA],
            "id": row["resource_id"],
            "externalId": row["external_id"],
            "userName": row["user_name"],
            "displayName": row["display_name"],
            "active": bool(row["active"]),
            "meta": {
                "resourceType": "User",
                "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["created_at"])),
                "lastModified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["updated_at"])),
                "location": "/scim/v2/Users/" + row["resource_id"],
            },
        }

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        method = environ.get("REQUEST_METHOD", "")
        if path != "/scim/v2/Users" and not path.startswith("/scim/v2/Users/"):
            return self._response(start_response, 404, {"detail": "Not found"})
        auth = environ.get("HTTP_AUTHORIZATION", "")
        if not isinstance(auth, str) or not auth.startswith("Bearer ") or auth.count(" ") != 1:
            return self._error(start_response, SCIMError(401, "invalidToken", "A valid SCIM bearer token is required"))
        try:
            scope = "scim.read" if method == "GET" else "scim.write"
            tenant = self.credentials.authenticate(auth[7:], scope)
            context = AdminContext(self.service_principal_id, tenant, int(self.identity.clock()))
            if path == "/scim/v2/Users" and method == "GET":
                query = parse_qs(environ.get("QUERY_STRING", ""), strict_parsing=False)
                start = int(query.get("startIndex", ["1"])[0])
                count = int(query.get("count", ["100"])[0])
                if not 1 <= start <= 1000000 or not 1 <= count <= 200:
                    raise SCIMError(400, "invalidValue", "Pagination values are out of range")
                filter_spec = _parse_filter(query.get("filter", [None])[0], {"username", "externalid", "displayname", "active"})
                rows, total = self.credentials.list_users(tenant, start, count, filter_spec)
                return self._response(start_response, 200, {
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": total, "startIndex": start, "itemsPerPage": len(rows),
                    "Resources": [self._resource(row) for row in rows],
                })
            if path == "/scim/v2/Users" and method == "POST":
                body = self._body(environ)
                external_id, user_name, display_name, active = self._user_fields(body)
                if self.credentials.get_by_external(tenant, external_id):
                    raise SCIMError(409, "uniqueness", "A user with this externalId already exists")
                self.identity.register_principal(context, user_name)
                resource_id = self.credentials.create_user(tenant, external_id, user_name, display_name, active)
                if not active:
                    self.lifecycle.set_principal_status(context, user_name, "disabled")
                row = self.credentials.get_user(tenant, resource_id)
                return self._response(start_response, 201, self._resource(row), [
                    ("Location", "/scim/v2/Users/" + resource_id),
                ])
            prefix = "/scim/v2/Users/"
            if path.startswith(prefix) and method in ("GET", "PUT", "PATCH", "DELETE"):
                resource_id = path[len(prefix):]
                if not resource_id or "/" in resource_id:
                    raise SCIMError(404, "noTarget", "User not found")
                row = self.credentials.get_user(tenant, resource_id)
                if row is None:
                    raise SCIMError(404, "noTarget", "User not found")
                if method == "GET":
                    return self._response(start_response, 200, self._resource(row))
                if method == "DELETE":
                    self.lifecycle.set_principal_status(context, row["user_name"], "disabled")
                    self.credentials.update_user(tenant, resource_id, row["user_name"], row["display_name"], False)
                    return self._response(start_response, 204, {})
                if method == "PATCH":
                    body = self._body(environ)
                    if body.get("schemas") != ["urn:ietf:params:scim:api:messages:2.0:PatchOp"]:
                        raise SCIMError(400, "invalidSyntax", "SCIM PatchOp schema is required")
                    operations = body.get("Operations")
                    if not isinstance(operations, list) or len(operations) != 1:
                        raise SCIMError(400, "invalidSyntax", "Exactly one SCIM operation is supported")
                    op = operations[0]
                    if not isinstance(op, dict) or set(op) != {"op", "path", "value"} or op["op"].lower() != "replace" or op["path"] != "active" or type(op["value"]) is not bool:
                        raise SCIMError(400, "invalidSyntax", "Only replace active with a boolean is supported")
                    active = op["value"]
                    self.lifecycle.set_principal_status(context, row["user_name"], "active" if active else "disabled")
                    self.credentials.update_user(tenant, resource_id, row["user_name"], row["display_name"], active)
                    return self._response(start_response, 200, self._resource(self.credentials.get_user(tenant, resource_id)))
                body = self._body(environ)
                external_id, user_name, display_name, active = self._user_fields(body)
                if external_id != row["external_id"]:
                    raise SCIMError(400, "mutability", "externalId is immutable")
                if user_name != row["user_name"]:
                    raise SCIMError(400, "mutability", "userName is immutable after provisioning")
                self.lifecycle.set_principal_status(context, user_name, "active" if active else "disabled")
                self.credentials.update_user(tenant, resource_id, user_name, display_name, active)
                return self._response(start_response, 200, self._resource(self.credentials.get_user(tenant, resource_id)))
            return self._response(start_response, 405, {"detail": "Method not allowed"})
        except SCIMError as exc:
            return self._error(start_response, exc)
        except (ValueError, TypeError):
            return self._error(start_response, SCIMError(400, "invalidValue", "Invalid SCIM request"))
        except IdentityAuthorizationError:
            return self._error(start_response, SCIMError(403, "forbidden", "SCIM provisioning is not authorized"))
        except Exception:
            return self._error(start_response, SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable"))


    def create_group(self, tenant_id, external_id, display_name):
        now = int(self.clock())
        resource_id = str(uuid.uuid4())
        with self._connect() as db:
            db.execute(
                "INSERT INTO scim_groups VALUES (?,?,?,?,?,?)",
                (resource_id, tenant_id, external_id, display_name, now, now),
            )
        return resource_id

    def get_group(self, tenant_id, resource_id):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM scim_groups WHERE tenant_id=? AND resource_id=?",
                (tenant_id, resource_id),
            ).fetchone()
            if row is None:
                return None
            members = db.execute(
                """SELECT u.resource_id,u.user_name FROM scim_group_members m
                JOIN scim_users u ON u.resource_id=m.user_id AND u.tenant_id=m.tenant_id
                WHERE m.tenant_id=? AND m.group_id=? ORDER BY u.user_name""",
                (tenant_id, resource_id),
            ).fetchall()
        result = dict(row)
        result["members"] = tuple(dict(member) for member in members)
        return result

    def list_groups(self, tenant_id, start, count, filter_spec=None):
        columns = {"externalid": "external_id", "displayname": "display_name"}
        clause, params = "tenant_id=?", [tenant_id]
        if filter_spec:
            attribute, value = filter_spec
            clause += " AND " + columns[attribute] + "=?"
            params.append(value)
        with self._connect() as db:
            ids = db.execute(
                f"SELECT resource_id FROM scim_groups WHERE {clause} ORDER BY display_name LIMIT ? OFFSET ?",
                (*params, count, start - 1),
            ).fetchall()
            total = db.execute(f"SELECT COUNT(*) FROM scim_groups WHERE {clause}", tuple(params)).fetchone()[0]
        return tuple(self.get_group(tenant_id, row["resource_id"]) for row in ids), total

    def replace_group_members(self, tenant_id, group_id, user_ids):
        with self._connect() as db:
            for user_id in user_ids:
                exists = db.execute(
                    "SELECT 1 FROM scim_users WHERE tenant_id=? AND resource_id=?",
                    (tenant_id, user_id),
                ).fetchone()
                if exists is None:
                    raise SCIMError(400, "invalidValue", "Group members must reference users in the same tenant")
            db.execute("DELETE FROM scim_group_members WHERE tenant_id=? AND group_id=?", (tenant_id, group_id))
            db.executemany(
                "INSERT INTO scim_group_members VALUES (?,?,?)",
                [(tenant_id, group_id, user_id) for user_id in user_ids],
            )
            db.execute("UPDATE scim_groups SET updated_at=? WHERE tenant_id=? AND resource_id=?",
                       (int(self.clock()), tenant_id, group_id))

    def delete_group(self, tenant_id, group_id):
        with self._connect() as db:
            changed = db.execute(
                "DELETE FROM scim_groups WHERE tenant_id=? AND resource_id=?",
                (tenant_id, group_id),
            ).rowcount
        return changed == 1


class SCIMGroupAPI:
    """SCIM Group resources with optional explicit, trusted group-to-role mapping.

    role_mappings is deployment-owned configuration mapping exact SCIM display
    names to pre-created SmithOS role IDs. No group payload can define a role.
    """

    def __init__(self, credentials, identity, *, role_mappings=None,
                 service_principal_id="scim-provisioner"):
        self.credentials = credentials
        self.identity = identity
        self.role_mappings = dict(role_mappings or {})
        if any(not _ID.fullmatch(name) or not _ID.fullmatch(role)
               for name, role in self.role_mappings.items()):
            raise ValueError("invalid trusted SCIM role mapping")
        self.service_principal_id = service_principal_id

    @staticmethod
    def _resource(row):
        return {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "id": row["resource_id"], "externalId": row["external_id"],
            "displayName": row["display_name"],
            "members": [{"value": m["resource_id"], "display": m["user_name"],
                         "$ref": "/scim/v2/Users/" + m["resource_id"]}
                        for m in row["members"]],
            "meta": {"resourceType": "Group",
                     "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["created_at"])),
                     "lastModified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["updated_at"]))},
        }

    def _apply_mapping(self, context, group_name, old_members, new_members):
        role_id = self.role_mappings.get(group_name)
        if role_id is None:
            return
        old = {m["user_name"] for m in old_members}
        new = {m["user_name"] for m in new_members}
        for principal in sorted(old - new):
            self.identity.revoke_role(context, principal, role_id)
        for principal in sorted(new - old):
            self.identity.assign_role(context, principal, role_id)

    def __call__(self, environ, start_response):
        path, method = environ.get("PATH_INFO", ""), environ.get("REQUEST_METHOD", "")
        if path != "/scim/v2/Groups" and not path.startswith("/scim/v2/Groups/"):
            return SCIMUserAPI._response(start_response, 404, {"detail": "Not found"})
        auth = environ.get("HTTP_AUTHORIZATION", "")
        try:
            if not isinstance(auth, str) or not auth.startswith("Bearer ") or auth.count(" ") != 1:
                raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
            scope = "scim.read" if method == "GET" else "scim.write"
            tenant = self.credentials.authenticate(auth[7:], scope)
            context = AdminContext(self.service_principal_id, tenant, int(self.identity.clock()))
            if path == "/scim/v2/Groups" and method == "GET":
                query = parse_qs(environ.get("QUERY_STRING", ""))
                start, count = int(query.get("startIndex", ["1"])[0]), int(query.get("count", ["100"])[0])
                if not 1 <= start <= 1000000 or not 1 <= count <= 200:
                    raise SCIMError(400, "invalidValue", "Pagination values are out of range")
                filter_spec = _parse_filter(query.get("filter", [None])[0], {"externalid", "displayname"})
                rows, total = self.credentials.list_groups(tenant, start, count, filter_spec)
                return SCIMUserAPI._response(start_response, 200, {
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": total, "startIndex": start, "itemsPerPage": len(rows),
                    "Resources": [self._resource(row) for row in rows],
                })
            if path == "/scim/v2/Groups" and method == "POST":
                body = SCIMUserAPI._body(environ)
                if body.get("schemas") != ["urn:ietf:params:scim:schemas:core:2.0:Group"] or set(body) - {"schemas", "externalId", "displayName", "members"}:
                    raise SCIMError(400, "invalidSyntax", "Invalid SCIM Group resource")
                external_id, name = body.get("externalId"), body.get("displayName")
                members = body.get("members", [])
                if not isinstance(external_id, str) or not _ID.fullmatch(external_id) or not isinstance(name, str) or not _ID.fullmatch(name):
                    raise SCIMError(400, "invalidValue", "Group identifiers are invalid")
                if not isinstance(members, list) or len(members) > 500:
                    raise SCIMError(400, "tooLarge", "Group membership is invalid")
                group_id = self.credentials.create_group(tenant, external_id, name)
                ids = []
                for member in members:
                    if not isinstance(member, dict) or set(member) != {"value"} or not isinstance(member["value"], str):
                        raise SCIMError(400, "invalidValue", "Each member must contain a user resource value")
                    ids.append(member["value"])
                if len(set(ids)) != len(ids):
                    raise SCIMError(400, "uniqueness", "Duplicate group member")
                self.credentials.replace_group_members(tenant, group_id, ids)
                row = self.credentials.get_group(tenant, group_id)
                self._apply_mapping(context, name, (), row["members"])
                return SCIMUserAPI._response(start_response, 201, self._resource(row),
                    [("Location", "/scim/v2/Groups/" + group_id)])
            prefix = "/scim/v2/Groups/"
            if path.startswith(prefix):
                group_id = path[len(prefix):]
                if not group_id or "/" in group_id:
                    raise SCIMError(404, "noTarget", "Group not found")
                old = self.credentials.get_group(tenant, group_id)
                if old is None:
                    raise SCIMError(404, "noTarget", "Group not found")
                if method == "GET":
                    return SCIMUserAPI._response(start_response, 200, self._resource(old))
                if method == "DELETE":
                    self._apply_mapping(context, old["display_name"], old["members"], ())
                    self.credentials.delete_group(tenant, group_id)
                    return SCIMUserAPI._response(start_response, 204, {})
                if method == "PUT":
                    body = SCIMUserAPI._body(environ)
                    if body.get("schemas") != ["urn:ietf:params:scim:schemas:core:2.0:Group"] or set(body) - {"schemas", "externalId", "displayName", "members"}:
                        raise SCIMError(400, "invalidSyntax", "Invalid SCIM Group resource")
                    if body.get("externalId") != old["external_id"] or body.get("displayName") != old["display_name"]:
                        raise SCIMError(400, "mutability", "Group externalId and displayName are immutable")
                    members = body.get("members", [])
                    if not isinstance(members, list) or len(members) > 500:
                        raise SCIMError(400, "tooLarge", "Group membership is invalid")
                    ids = [m.get("value") for m in members if isinstance(m, dict) and set(m) == {"value"} and isinstance(m.get("value"), str)]
                    if len(ids) != len(members) or len(set(ids)) != len(ids):
                        raise SCIMError(400, "invalidValue", "Invalid or duplicate group members")
                    self.credentials.replace_group_members(tenant, group_id, ids)
                    new = self.credentials.get_group(tenant, group_id)
                    self._apply_mapping(context, old["display_name"], old["members"], new["members"])
                    return SCIMUserAPI._response(start_response, 200, self._resource(new))
            return SCIMUserAPI._response(start_response, 405, {"detail": "Method not allowed"})
        except SCIMError as exc:
            return SCIMUserAPI._error(start_response, exc)
        except IdentityAuthorizationError:
            return SCIMUserAPI._error(start_response, SCIMError(403, "forbidden", "SCIM group mapping is not authorized"))
        except Exception:
            return SCIMUserAPI._error(start_response, SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable"))
, re.IGNORECASE)


def _parse_filter(value, allowed):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 512:
        raise SCIMError(400, "invalidFilter", "Unsupported SCIM filter")
    match = _FILTER.fullmatch(value.strip())
    if match is None or match.group(1).lower() not in allowed:
        raise SCIMError(400, "invalidFilter", "Only exact attribute equality filters are supported")
    attribute = match.group(1).lower()
    raw = match.group(2) if match.group(2) is not None else match.group(3)
    if attribute == "active":
        if raw.lower() not in ("true", "false"):
            raise SCIMError(400, "invalidFilter", "Invalid boolean filter")
        parsed = 1 if raw.lower() == "true" else 0
    else:
        parsed = raw
    return attribute, parsed


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


class SCIMCredentialStore:
    """Private SQLite store for tenant-scoped SCIM bearer credentials/resources."""

    def __init__(self, database: str | Path, *, clock: Callable[[], float] = time.time):
        self.database = str(database)
        self.clock = clock
        path = Path(database)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise SCIMError(503, "invalidValue", "SCIM state directory must be private")
        if path.is_symlink():
            raise SCIMError(503, "invalidValue", "SCIM database must not be a symlink")
        existed = path.exists()
        if existed:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise SCIMError(503, "invalidValue", "SCIM database must be private")
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS scim_credentials (
                    token_digest TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS scim_users (
                    resource_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    user_name TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0,1)),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(tenant_id, external_id),
                    UNIQUE(tenant_id, user_name)
                );
                CREATE INDEX IF NOT EXISTS idx_scim_users_tenant
                  ON scim_users(tenant_id, user_name);
                CREATE TABLE IF NOT EXISTS scim_groups (
                    resource_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(tenant_id, external_id),
                    UNIQUE(tenant_id, display_name)
                );
                CREATE TABLE IF NOT EXISTS scim_group_members (
                    tenant_id TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    PRIMARY KEY(tenant_id, group_id, user_id),
                    FOREIGN KEY(group_id) REFERENCES scim_groups(resource_id) ON DELETE CASCADE,
                    FOREIGN KEY(user_id) REFERENCES scim_users(resource_id) ON DELETE CASCADE
                );
            """)
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=5.0, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def issue(self, tenant_id: str, scopes=("scim.read", "scim.write")) -> str:
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        if not isinstance(scopes, (tuple, list)) or not scopes or any(
            scope not in ("scim.read", "scim.write") for scope in scopes
        ):
            raise ValueError("invalid_scim_scopes")
        token = "sos_scim_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._connect() as db:
            db.execute(
                "INSERT INTO scim_credentials VALUES (?,?,?,?,NULL)",
                (digest, tenant_id, " ".join(sorted(set(scopes))), int(self.clock())),
            )
        return token

    def revoke(self, token: str) -> bool:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as db:
            changed = db.execute(
                "UPDATE scim_credentials SET revoked_at=? WHERE token_digest=? AND revoked_at IS NULL",
                (int(self.clock()), digest),
            ).rowcount
        return changed == 1

    def authenticate(self, token: str, scope: str):
        if not isinstance(token, str) or not token or len(token) > 256:
            raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as db:
            row = db.execute(
                "SELECT tenant_id,scopes FROM scim_credentials WHERE token_digest=? AND revoked_at IS NULL",
                (digest,),
            ).fetchone()
        if row is None or scope not in row["scopes"].split():
            raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
        return row["tenant_id"]

    def create_user(self, tenant_id, external_id, user_name, display_name, active):
        now = int(self.clock())
        resource_id = str(uuid.uuid4())
        with self._connect() as db:
            db.execute(
                """INSERT INTO scim_users
                VALUES (?,?,?,?,?,?,?,?)""",
                (resource_id, tenant_id, external_id, user_name, display_name,
                 int(active), now, now),
            )
        return resource_id

    def get_user(self, tenant_id, resource_id):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM scim_users WHERE tenant_id=? AND resource_id=?",
                (tenant_id, resource_id),
            ).fetchone()
        return dict(row) if row else None

    def get_by_external(self, tenant_id, external_id):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM scim_users WHERE tenant_id=? AND external_id=?",
                (tenant_id, external_id),
            ).fetchone()
        return dict(row) if row else None

    def update_user(self, tenant_id, resource_id, user_name, display_name, active):
        with self._connect() as db:
            changed = db.execute(
                """UPDATE scim_users SET user_name=?,display_name=?,active=?,updated_at=?
                WHERE tenant_id=? AND resource_id=?""",
                (user_name, display_name, int(active), int(self.clock()), tenant_id, resource_id),
            ).rowcount
        return changed == 1

    def list_users(self, tenant_id, start, count):
        with self._connect() as db:
            rows = db.execute(
                """SELECT * FROM scim_users WHERE tenant_id=?
                ORDER BY user_name LIMIT ? OFFSET ?""",
                (tenant_id, count, start - 1),
            ).fetchall()
            total = db.execute(
                "SELECT COUNT(*) FROM scim_users WHERE tenant_id=?", (tenant_id,)
            ).fetchone()[0]
        return tuple(dict(row) for row in rows), total


class SCIMUserAPI:
    """SCIM 2.0 User endpoints mounted at /scim/v2/Users."""

    def __init__(
        self,
        credentials: SCIMCredentialStore,
        identity: IdentityAuthorizationService,
        lifecycle: IdentityLifecycleService,
        *,
        service_principal_id: str = "scim-provisioner",
    ):
        if not isinstance(credentials, SCIMCredentialStore):
            raise ValueError("SCIM credential store required")
        if not isinstance(identity, IdentityAuthorizationService):
            raise ValueError("identity service required")
        if not isinstance(lifecycle, IdentityLifecycleService):
            raise ValueError("identity lifecycle service required")
        if not _ID.fullmatch(service_principal_id):
            raise ValueError("invalid SCIM service principal")
        self.credentials = credentials
        self.identity = identity
        self.lifecycle = lifecycle
        self.service_principal_id = service_principal_id

    @staticmethod
    def _response(start_response, status, body, headers=()):
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        start_response(f"{status} {HTTPStatus(status).phrase}", [
            ("Content-Type", "application/scim+json; charset=utf-8"),
            ("Content-Length", str(len(payload))),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
            *headers,
        ])
        return [payload]

    @staticmethod
    def _error(start_response, error):
        body = {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": str(error.status),
            "scimType": error.scim_type,
            "detail": error.detail,
        }
        headers = [("WWW-Authenticate", 'Bearer realm="smithos-scim"')] if error.status == 401 else []
        return SCIMUserAPI._response(start_response, error.status, body, headers)

    @staticmethod
    def _body(environ):
        length = environ.get("CONTENT_LENGTH", "")
        if not length or not length.isdigit():
            raise SCIMError(400, "invalidSyntax", "A valid Content-Length is required")
        size = int(length)
        if size > _MAX_BODY:
            raise SCIMError(413, "tooLarge", "SCIM request body exceeds 16 KiB")
        raw = environ["wsgi.input"].read(size)
        if len(raw) != size:
            raise SCIMError(400, "invalidSyntax", "Incomplete request body")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise SCIMError(400, "invalidSyntax", "Invalid SCIM JSON") from exc
        if not isinstance(value, dict):
            raise SCIMError(400, "invalidSyntax", "SCIM object required")
        return value

    @staticmethod
    def _user_fields(body, *, partial=False):
        allowed = {"schemas", "externalId", "userName", "displayName", "active", "name", "meta", "id"}
        if set(body) - allowed:
            raise SCIMError(400, "invalidSyntax", "Unsupported SCIM User attribute")
        if not partial and body.get("schemas") != [_USER_SCHEMA]:
            raise SCIMError(400, "invalidSyntax", "SCIM User schema is required")
        external_id = body.get("externalId")
        user_name = body.get("userName")
        display_name = body.get("displayName", user_name)
        active = body.get("active", True)
        if not isinstance(external_id, str) or not _ID.fullmatch(external_id):
            raise SCIMError(400, "invalidValue", "externalId must be a bounded SmithOS identifier")
        if not isinstance(user_name, str) or not _ID.fullmatch(user_name):
            raise SCIMError(400, "invalidValue", "userName must be a bounded SmithOS identifier")
        if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 256:
            raise SCIMError(400, "invalidValue", "displayName is invalid")
        if type(active) is not bool:
            raise SCIMError(400, "invalidValue", "active must be boolean")
        return external_id, user_name, display_name.strip(), active

    @staticmethod
    def _resource(row):
        return {
            "schemas": [_USER_SCHEMA],
            "id": row["resource_id"],
            "externalId": row["external_id"],
            "userName": row["user_name"],
            "displayName": row["display_name"],
            "active": bool(row["active"]),
            "meta": {
                "resourceType": "User",
                "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["created_at"])),
                "lastModified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["updated_at"])),
                "location": "/scim/v2/Users/" + row["resource_id"],
            },
        }

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        method = environ.get("REQUEST_METHOD", "")
        if path != "/scim/v2/Users" and not path.startswith("/scim/v2/Users/"):
            return self._response(start_response, 404, {"detail": "Not found"})
        auth = environ.get("HTTP_AUTHORIZATION", "")
        if not isinstance(auth, str) or not auth.startswith("Bearer ") or auth.count(" ") != 1:
            return self._error(start_response, SCIMError(401, "invalidToken", "A valid SCIM bearer token is required"))
        try:
            scope = "scim.read" if method == "GET" else "scim.write"
            tenant = self.credentials.authenticate(auth[7:], scope)
            context = AdminContext(self.service_principal_id, tenant, int(self.identity.clock()))
            if path == "/scim/v2/Users" and method == "GET":
                query = parse_qs(environ.get("QUERY_STRING", ""), strict_parsing=False)
                start = int(query.get("startIndex", ["1"])[0])
                count = int(query.get("count", ["100"])[0])
                if not 1 <= start <= 1000000 or not 1 <= count <= 200:
                    raise SCIMError(400, "invalidValue", "Pagination values are out of range")
                rows, total = self.credentials.list_users(tenant, start, count)
                return self._response(start_response, 200, {
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": total, "startIndex": start, "itemsPerPage": len(rows),
                    "Resources": [self._resource(row) for row in rows],
                })
            if path == "/scim/v2/Users" and method == "POST":
                body = self._body(environ)
                external_id, user_name, display_name, active = self._user_fields(body)
                if self.credentials.get_by_external(tenant, external_id):
                    raise SCIMError(409, "uniqueness", "A user with this externalId already exists")
                self.identity.register_principal(context, user_name)
                resource_id = self.credentials.create_user(tenant, external_id, user_name, display_name, active)
                if not active:
                    self.lifecycle.set_principal_status(context, user_name, "disabled")
                row = self.credentials.get_user(tenant, resource_id)
                return self._response(start_response, 201, self._resource(row), [
                    ("Location", "/scim/v2/Users/" + resource_id),
                ])
            prefix = "/scim/v2/Users/"
            if path.startswith(prefix) and method in ("GET", "PUT", "PATCH", "DELETE"):
                resource_id = path[len(prefix):]
                if not resource_id or "/" in resource_id:
                    raise SCIMError(404, "noTarget", "User not found")
                row = self.credentials.get_user(tenant, resource_id)
                if row is None:
                    raise SCIMError(404, "noTarget", "User not found")
                if method == "GET":
                    return self._response(start_response, 200, self._resource(row))
                if method == "DELETE":
                    self.lifecycle.set_principal_status(context, row["user_name"], "disabled")
                    self.credentials.update_user(tenant, resource_id, row["user_name"], row["display_name"], False)
                    return self._response(start_response, 204, {})
                if method == "PATCH":
                    body = self._body(environ)
                    if body.get("schemas") != ["urn:ietf:params:scim:api:messages:2.0:PatchOp"]:
                        raise SCIMError(400, "invalidSyntax", "SCIM PatchOp schema is required")
                    operations = body.get("Operations")
                    if not isinstance(operations, list) or len(operations) != 1:
                        raise SCIMError(400, "invalidSyntax", "Exactly one SCIM operation is supported")
                    op = operations[0]
                    if not isinstance(op, dict) or set(op) != {"op", "path", "value"} or op["op"].lower() != "replace" or op["path"] != "active" or type(op["value"]) is not bool:
                        raise SCIMError(400, "invalidSyntax", "Only replace active with a boolean is supported")
                    active = op["value"]
                    self.lifecycle.set_principal_status(context, row["user_name"], "active" if active else "disabled")
                    self.credentials.update_user(tenant, resource_id, row["user_name"], row["display_name"], active)
                    return self._response(start_response, 200, self._resource(self.credentials.get_user(tenant, resource_id)))
                body = self._body(environ)
                external_id, user_name, display_name, active = self._user_fields(body)
                if external_id != row["external_id"]:
                    raise SCIMError(400, "mutability", "externalId is immutable")
                if user_name != row["user_name"]:
                    raise SCIMError(400, "mutability", "userName is immutable after provisioning")
                self.lifecycle.set_principal_status(context, user_name, "active" if active else "disabled")
                self.credentials.update_user(tenant, resource_id, user_name, display_name, active)
                return self._response(start_response, 200, self._resource(self.credentials.get_user(tenant, resource_id)))
            return self._response(start_response, 405, {"detail": "Method not allowed"})
        except SCIMError as exc:
            return self._error(start_response, exc)
        except (ValueError, TypeError):
            return self._error(start_response, SCIMError(400, "invalidValue", "Invalid SCIM request"))
        except IdentityAuthorizationError:
            return self._error(start_response, SCIMError(403, "forbidden", "SCIM provisioning is not authorized"))
        except Exception:
            return self._error(start_response, SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable"))


    def create_group(self, tenant_id, external_id, display_name):
        now = int(self.clock())
        resource_id = str(uuid.uuid4())
        with self._connect() as db:
            db.execute(
                "INSERT INTO scim_groups VALUES (?,?,?,?,?,?)",
                (resource_id, tenant_id, external_id, display_name, now, now),
            )
        return resource_id

    def get_group(self, tenant_id, resource_id):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM scim_groups WHERE tenant_id=? AND resource_id=?",
                (tenant_id, resource_id),
            ).fetchone()
            if row is None:
                return None
            members = db.execute(
                """SELECT u.resource_id,u.user_name FROM scim_group_members m
                JOIN scim_users u ON u.resource_id=m.user_id AND u.tenant_id=m.tenant_id
                WHERE m.tenant_id=? AND m.group_id=? ORDER BY u.user_name""",
                (tenant_id, resource_id),
            ).fetchall()
        result = dict(row)
        result["members"] = tuple(dict(member) for member in members)
        return result

    def list_groups(self, tenant_id, start, count):
        with self._connect() as db:
            ids = db.execute(
                """SELECT resource_id FROM scim_groups WHERE tenant_id=?
                ORDER BY display_name LIMIT ? OFFSET ?""",
                (tenant_id, count, start - 1),
            ).fetchall()
            total = db.execute("SELECT COUNT(*) FROM scim_groups WHERE tenant_id=?", (tenant_id,)).fetchone()[0]
        return tuple(self.get_group(tenant_id, row["resource_id"]) for row in ids), total

    def replace_group_members(self, tenant_id, group_id, user_ids):
        with self._connect() as db:
            for user_id in user_ids:
                exists = db.execute(
                    "SELECT 1 FROM scim_users WHERE tenant_id=? AND resource_id=?",
                    (tenant_id, user_id),
                ).fetchone()
                if exists is None:
                    raise SCIMError(400, "invalidValue", "Group members must reference users in the same tenant")
            db.execute("DELETE FROM scim_group_members WHERE tenant_id=? AND group_id=?", (tenant_id, group_id))
            db.executemany(
                "INSERT INTO scim_group_members VALUES (?,?,?)",
                [(tenant_id, group_id, user_id) for user_id in user_ids],
            )
            db.execute("UPDATE scim_groups SET updated_at=? WHERE tenant_id=? AND resource_id=?",
                       (int(self.clock()), tenant_id, group_id))

    def delete_group(self, tenant_id, group_id):
        with self._connect() as db:
            changed = db.execute(
                "DELETE FROM scim_groups WHERE tenant_id=? AND resource_id=?",
                (tenant_id, group_id),
            ).rowcount
        return changed == 1


class SCIMGroupAPI:
    """SCIM Group resources with optional explicit, trusted group-to-role mapping.

    role_mappings is deployment-owned configuration mapping exact SCIM display
    names to pre-created SmithOS role IDs. No group payload can define a role.
    """

    def __init__(self, credentials, identity, *, role_mappings=None,
                 service_principal_id="scim-provisioner"):
        self.credentials = credentials
        self.identity = identity
        self.role_mappings = dict(role_mappings or {})
        if any(not _ID.fullmatch(name) or not _ID.fullmatch(role)
               for name, role in self.role_mappings.items()):
            raise ValueError("invalid trusted SCIM role mapping")
        self.service_principal_id = service_principal_id

    @staticmethod
    def _resource(row):
        return {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "id": row["resource_id"], "externalId": row["external_id"],
            "displayName": row["display_name"],
            "members": [{"value": m["resource_id"], "display": m["user_name"],
                         "$ref": "/scim/v2/Users/" + m["resource_id"]}
                        for m in row["members"]],
            "meta": {"resourceType": "Group",
                     "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["created_at"])),
                     "lastModified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["updated_at"]))},
        }

    def _apply_mapping(self, context, group_name, old_members, new_members):
        role_id = self.role_mappings.get(group_name)
        if role_id is None:
            return
        old = {m["user_name"] for m in old_members}
        new = {m["user_name"] for m in new_members}
        for principal in sorted(old - new):
            self.identity.revoke_role(context, principal, role_id)
        for principal in sorted(new - old):
            self.identity.assign_role(context, principal, role_id)

    def __call__(self, environ, start_response):
        path, method = environ.get("PATH_INFO", ""), environ.get("REQUEST_METHOD", "")
        if path != "/scim/v2/Groups" and not path.startswith("/scim/v2/Groups/"):
            return SCIMUserAPI._response(start_response, 404, {"detail": "Not found"})
        auth = environ.get("HTTP_AUTHORIZATION", "")
        try:
            if not isinstance(auth, str) or not auth.startswith("Bearer ") or auth.count(" ") != 1:
                raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
            scope = "scim.read" if method == "GET" else "scim.write"
            tenant = self.credentials.authenticate(auth[7:], scope)
            context = AdminContext(self.service_principal_id, tenant, int(self.identity.clock()))
            if path == "/scim/v2/Groups" and method == "GET":
                query = parse_qs(environ.get("QUERY_STRING", ""))
                start, count = int(query.get("startIndex", ["1"])[0]), int(query.get("count", ["100"])[0])
                if not 1 <= start <= 1000000 or not 1 <= count <= 200:
                    raise SCIMError(400, "invalidValue", "Pagination values are out of range")
                rows, total = self.credentials.list_groups(tenant, start, count)
                return SCIMUserAPI._response(start_response, 200, {
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": total, "startIndex": start, "itemsPerPage": len(rows),
                    "Resources": [self._resource(row) for row in rows],
                })
            if path == "/scim/v2/Groups" and method == "POST":
                body = SCIMUserAPI._body(environ)
                if body.get("schemas") != ["urn:ietf:params:scim:schemas:core:2.0:Group"] or set(body) - {"schemas", "externalId", "displayName", "members"}:
                    raise SCIMError(400, "invalidSyntax", "Invalid SCIM Group resource")
                external_id, name = body.get("externalId"), body.get("displayName")
                members = body.get("members", [])
                if not isinstance(external_id, str) or not _ID.fullmatch(external_id) or not isinstance(name, str) or not _ID.fullmatch(name):
                    raise SCIMError(400, "invalidValue", "Group identifiers are invalid")
                if not isinstance(members, list) or len(members) > 500:
                    raise SCIMError(400, "tooLarge", "Group membership is invalid")
                group_id = self.credentials.create_group(tenant, external_id, name)
                ids = []
                for member in members:
                    if not isinstance(member, dict) or set(member) != {"value"} or not isinstance(member["value"], str):
                        raise SCIMError(400, "invalidValue", "Each member must contain a user resource value")
                    ids.append(member["value"])
                if len(set(ids)) != len(ids):
                    raise SCIMError(400, "uniqueness", "Duplicate group member")
                self.credentials.replace_group_members(tenant, group_id, ids)
                row = self.credentials.get_group(tenant, group_id)
                self._apply_mapping(context, name, (), row["members"])
                return SCIMUserAPI._response(start_response, 201, self._resource(row),
                    [("Location", "/scim/v2/Groups/" + group_id)])
            prefix = "/scim/v2/Groups/"
            if path.startswith(prefix):
                group_id = path[len(prefix):]
                if not group_id or "/" in group_id:
                    raise SCIMError(404, "noTarget", "Group not found")
                old = self.credentials.get_group(tenant, group_id)
                if old is None:
                    raise SCIMError(404, "noTarget", "Group not found")
                if method == "GET":
                    return SCIMUserAPI._response(start_response, 200, self._resource(old))
                if method == "DELETE":
                    self._apply_mapping(context, old["display_name"], old["members"], ())
                    self.credentials.delete_group(tenant, group_id)
                    return SCIMUserAPI._response(start_response, 204, {})
                if method == "PUT":
                    body = SCIMUserAPI._body(environ)
                    if body.get("schemas") != ["urn:ietf:params:scim:schemas:core:2.0:Group"] or set(body) - {"schemas", "externalId", "displayName", "members"}:
                        raise SCIMError(400, "invalidSyntax", "Invalid SCIM Group resource")
                    if body.get("externalId") != old["external_id"] or body.get("displayName") != old["display_name"]:
                        raise SCIMError(400, "mutability", "Group externalId and displayName are immutable")
                    members = body.get("members", [])
                    if not isinstance(members, list) or len(members) > 500:
                        raise SCIMError(400, "tooLarge", "Group membership is invalid")
                    ids = [m.get("value") for m in members if isinstance(m, dict) and set(m) == {"value"} and isinstance(m.get("value"), str)]
                    if len(ids) != len(members) or len(set(ids)) != len(ids):
                        raise SCIMError(400, "invalidValue", "Invalid or duplicate group members")
                    self.credentials.replace_group_members(tenant, group_id, ids)
                    new = self.credentials.get_group(tenant, group_id)
                    self._apply_mapping(context, old["display_name"], old["members"], new["members"])
                    return SCIMUserAPI._response(start_response, 200, self._resource(new))
            return SCIMUserAPI._response(start_response, 405, {"detail": "Method not allowed"})
        except SCIMError as exc:
            return SCIMUserAPI._error(start_response, exc)
        except IdentityAuthorizationError:
            return SCIMUserAPI._error(start_response, SCIMError(403, "forbidden", "SCIM group mapping is not authorized"))
        except Exception:
            return SCIMUserAPI._error(start_response, SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable"))



class SCIMDiscoveryAPI:
    """Unauthenticated SCIM capability/schema discovery endpoints."""

    _SCHEMA_BASE = "urn:ietf:params:scim:schemas:core:2.0:"

    def __init__(self, *, base_path="/scim/v2"):
        if base_path != "/scim/v2":
            raise ValueError("Only the canonical SCIM base path is supported")
        self.base_path = base_path

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        method = environ.get("REQUEST_METHOD", "")
        if method != "GET":
            return SCIMUserAPI._response(start_response, 405, {"detail": "Method not allowed"})
        if path == self.base_path + "/ServiceProviderConfig":
            body = {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": {"supported": True},
                "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": _MAX_BODY},
                "filter": {"supported": True, "maxResults": 200},
                "changePassword": {"supported": False},
                "sort": {"supported": False},
                "etag": {"supported": False},
                "authenticationSchemes": [{
                    "type": "oauthbearertoken", "name": "Bearer Token",
                    "description": "Tenant-scoped SmithOS SCIM bearer credential",
                    "specUri": "https://www.rfc-editor.org/rfc/rfc6750",
                    "primary": True,
                }],
            }
            return SCIMUserAPI._response(start_response, 200, body)
        if path == self.base_path + "/ResourceTypes":
            resources = [
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                 "id": "User", "name": "User", "endpoint": "/Users",
                 "schema": self._SCHEMA_BASE + "User"},
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                 "id": "Group", "name": "Group", "endpoint": "/Groups",
                 "schema": self._SCHEMA_BASE + "Group"},
            ]
            return SCIMUserAPI._response(start_response, 200, {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                "totalResults": len(resources), "Resources": resources,
            })
        if path == self.base_path + "/Schemas":
            schemas = [
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                 "id": self._SCHEMA_BASE + "User", "name": "User",
                 "attributes": [
                     {"name": "externalId", "type": "string", "multiValued": False, "required": True, "mutability": "readWrite"},
                     {"name": "userName", "type": "string", "multiValued": False, "required": True, "mutability": "readWrite"},
                     {"name": "displayName", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                     {"name": "active", "type": "boolean", "multiValued": False, "required": False, "mutability": "readWrite"},
                 ]},
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                 "id": self._SCHEMA_BASE + "Group", "name": "Group",
                 "attributes": [
                     {"name": "externalId", "type": "string", "multiValued": False, "required": True, "mutability": "readWrite"},
                     {"name": "displayName", "type": "string", "multiValued": False, "required": True, "mutability": "readWrite"},
                     {"name": "members", "type": "complex", "multiValued": True, "required": False, "mutability": "readWrite"},
                 ]},
            ]
            return SCIMUserAPI._response(start_response, 200, {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                "totalResults": len(schemas), "Resources": schemas,
            })
        return SCIMUserAPI._response(start_response, 404, {"detail": "Not found"})
