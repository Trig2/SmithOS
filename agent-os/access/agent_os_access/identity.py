"""Tenant-scoped RBAC reference engine for SmithOS identity authorization.

Authentication is supplied by the OIDC/session layer. This module owns
SmithOS-local principal status, role assignments, and exact permission grants.
It deliberately does not interpret identity-provider role/group claims.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from typing import Callable


class IdentityAuthorizationError(Exception):
    """Generic identity administration or authorization failure."""


@dataclass(frozen=True)
class AdminContext:
    """Trusted adapter context; never deserialize this from a client request."""
    principal_id: str
    tenant_id: str
    authenticated_at: int
    assurance: str = "standard"


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
    principal_id: str
    tenant_id: str
    permission: str
    role_ids: tuple[str, ...] = ()


AdminAuthorizer = Callable[[AdminContext, str], bool]
_PERMISSION = re.compile(r"^[a-z][a-z0-9_.:-]{1,127}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@|/-]{0,254}$")


class IdentityAuthorizationService:
    """SQLite-backed, tenant-isolated RBAC with deny-by-default decisions.

    The injected admin_authorizer is a mandatory trusted integration point.
    It must verify the authenticated administrator and the requested
    management permission from trusted server-side state, never request data.
    """

    def __init__(
        self,
        database: str | Path,
        *,
        admin_authorizer: AdminAuthorizer,
        clock: Callable[[], float] = time.time,
    ):
        if not callable(admin_authorizer):
            raise ValueError("a trusted admin_authorizer is required")
        self.database = str(database)
        self.admin_authorizer = admin_authorizer
        self.clock = clock
        path = Path(self.database)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise IdentityAuthorizationError("identity_directory_must_be_private")
        if path.is_symlink():
            raise IdentityAuthorizationError("identity_database_must_not_be_symlink")
        existed = path.exists()
        if existed:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise IdentityAuthorizationError("identity_database_must_be_private")
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS identity_principals (
                    tenant_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','disabled')),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, principal_id)
                );
                CREATE TABLE IF NOT EXISTS identity_roles (
                    tenant_id TEXT NOT NULL,
                    role_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    created_by TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, role_id)
                );
                CREATE TABLE IF NOT EXISTS identity_role_permissions (
                    tenant_id TEXT NOT NULL,
                    role_id TEXT NOT NULL,
                    permission TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, role_id, permission),
                    FOREIGN KEY (tenant_id, role_id)
                      REFERENCES identity_roles(tenant_id, role_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS identity_principal_roles (
                    tenant_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    role_id TEXT NOT NULL,
                    assigned_at INTEGER NOT NULL,
                    assigned_by TEXT NOT NULL,
                    expires_at INTEGER,
                    revoked_at INTEGER,
                    PRIMARY KEY (tenant_id, principal_id, role_id),
                    FOREIGN KEY (tenant_id, principal_id)
                      REFERENCES identity_principals(tenant_id, principal_id),
                    FOREIGN KEY (tenant_id, role_id)
                      REFERENCES identity_roles(tenant_id, role_id)
                );
                CREATE INDEX IF NOT EXISTS idx_identity_assignments_principal
                  ON identity_principal_roles(tenant_id, principal_id, expires_at, revoked_at);
                CREATE TABLE IF NOT EXISTS identity_audit (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at INTEGER NOT NULL,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    outcome TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_identity_audit_tenant
                  ON identity_audit(tenant_id, occurred_at);
            """)
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=5.0, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    @staticmethod
    def _valid_id(value: str, field: str) -> None:
        if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
            raise IdentityAuthorizationError("invalid_" + field)

    def _admin(self, context: AdminContext, permission: str) -> None:
        if not isinstance(context, AdminContext):
            raise IdentityAuthorizationError("trusted_admin_context_required")
        self._valid_id(context.principal_id, "actor")
        self._valid_id(context.tenant_id, "tenant")
        if (type(context.authenticated_at) is not int or context.authenticated_at <= 0
                or context.authenticated_at > int(self.clock()) + 60):
            raise IdentityAuthorizationError("invalid_admin_authentication_context")
        try:
            allowed = self.admin_authorizer(context, permission)
        except Exception as exc:
            raise IdentityAuthorizationError("identity_admin_authorization_unavailable") from exc
        if allowed is not True:
            raise IdentityAuthorizationError("identity_admin_forbidden")

    @staticmethod
    def _audit(db, context: AdminContext, event: str, target: str, outcome: str, now: int):
        db.execute(
            """INSERT INTO identity_audit
            (occurred_at,tenant_id,actor_id,event_type,target_id,outcome)
            VALUES (?,?,?,?,?,?)""",
            (now, context.tenant_id, context.principal_id, event, target, outcome),
        )

    def register_principal(self, context: AdminContext, principal_id: str) -> None:
        self._admin(context, "identity.principals.manage")
        self._valid_id(principal_id, "principal")
        now = int(self.clock())
        with self._connect() as db:
            db.execute(
                """INSERT INTO identity_principals
                (tenant_id,principal_id,status,created_at,updated_at)
                VALUES (?,?, 'active', ?, ?)
                ON CONFLICT(tenant_id,principal_id) DO UPDATE SET
                  status='active', updated_at=excluded.updated_at""",
                (context.tenant_id, principal_id, now, now),
            )
            self._audit(db, context, "principal.register", principal_id, "success", now)

    def set_principal_status(self, context: AdminContext, principal_id: str, status: str) -> None:
        self._admin(context, "identity.principals.manage")
        self._valid_id(principal_id, "principal")
        if status not in ("active", "disabled"):
            raise IdentityAuthorizationError("invalid_principal_status")
        now = int(self.clock())
        with self._connect() as db:
            changed = db.execute(
                """UPDATE identity_principals SET status=?,updated_at=?
                WHERE tenant_id=? AND principal_id=?""",
                (status, now, context.tenant_id, principal_id),
            ).rowcount
            if changed != 1:
                self._audit(db, context, "principal.status", principal_id, "not_found", now)
                raise IdentityAuthorizationError("principal_not_found")
            if status == "disabled":
                db.execute(
                    """UPDATE identity_principal_roles SET revoked_at=?
                    WHERE tenant_id=? AND principal_id=? AND revoked_at IS NULL""",
                    (now, context.tenant_id, principal_id),
                )
            self._audit(db, context, "principal.status", principal_id, status, now)

    def create_role(self, context: AdminContext, role_id: str, display_name: str, description: str = "") -> None:
        self._admin(context, "identity.roles.manage")
        self._valid_id(role_id, "role")
        if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 128:
            raise IdentityAuthorizationError("invalid_role_display_name")
        if not isinstance(description, str) or len(description) > 1024:
            raise IdentityAuthorizationError("invalid_role_description")
        now = int(self.clock())
        with self._connect() as db:
            db.execute(
                """INSERT INTO identity_roles
                (tenant_id,role_id,display_name,description,created_at,created_by)
                VALUES (?,?,?,?,?,?)""",
                (context.tenant_id, role_id, display_name.strip(), description,
                 now, context.principal_id),
            )
            self._audit(db, context, "role.create", role_id, "success", now)

    def grant_permission(self, context: AdminContext, role_id: str, permission: str) -> None:
        self._admin(context, "identity.roles.manage")
        self._valid_id(role_id, "role")
        if not isinstance(permission, str) or not _PERMISSION.fullmatch(permission):
            raise IdentityAuthorizationError("invalid_permission")
        now = int(self.clock())
        with self._connect() as db:
            role = db.execute(
                "SELECT 1 FROM identity_roles WHERE tenant_id=? AND role_id=?",
                (context.tenant_id, role_id),
            ).fetchone()
            if role is None:
                raise IdentityAuthorizationError("role_not_found")
            db.execute(
                "INSERT OR IGNORE INTO identity_role_permissions VALUES (?,?,?)",
                (context.tenant_id, role_id, permission),
            )
            self._audit(db, context, "role.permission.grant", role_id + ":" + permission, "success", now)

    def revoke_permission(self, context: AdminContext, role_id: str, permission: str) -> None:
        self._admin(context, "identity.roles.manage")
        self._valid_id(role_id, "role")
        if not isinstance(permission, str) or not _PERMISSION.fullmatch(permission):
            raise IdentityAuthorizationError("invalid_permission")
        now = int(self.clock())
        with self._connect() as db:
            changed = db.execute(
                """DELETE FROM identity_role_permissions
                WHERE tenant_id=? AND role_id=? AND permission=?""",
                (context.tenant_id, role_id, permission),
            ).rowcount
            self._audit(db, context, "role.permission.revoke",
                        role_id + ":" + permission, "success" if changed else "not_found", now)

    def assign_role(
        self, context: AdminContext, principal_id: str, role_id: str, *, expires_at: int | None = None
    ) -> None:
        self._admin(context, "identity.assignments.manage")
        self._valid_id(principal_id, "principal")
        self._valid_id(role_id, "role")
        now = int(self.clock())
        if expires_at is not None and (not isinstance(expires_at, int) or not now < expires_at <= now + 366 * 86400):
            raise IdentityAuthorizationError("invalid_assignment_expiry")
        with self._connect() as db:
            principal = db.execute(
                "SELECT status FROM identity_principals WHERE tenant_id=? AND principal_id=?",
                (context.tenant_id, principal_id),
            ).fetchone()
            role = db.execute(
                "SELECT 1 FROM identity_roles WHERE tenant_id=? AND role_id=?",
                (context.tenant_id, role_id),
            ).fetchone()
            if principal is None or principal["status"] != "active" or role is None:
                raise IdentityAuthorizationError("principal_or_role_unavailable")
            db.execute(
                """INSERT INTO identity_principal_roles
                (tenant_id,principal_id,role_id,assigned_at,assigned_by,expires_at,revoked_at)
                VALUES (?,?,?,?,?,?,NULL)
                ON CONFLICT(tenant_id,principal_id,role_id) DO UPDATE SET
                  assigned_at=excluded.assigned_at, assigned_by=excluded.assigned_by,
                  expires_at=excluded.expires_at, revoked_at=NULL""",
                (context.tenant_id, principal_id, role_id, now, context.principal_id, expires_at),
            )
            self._audit(db, context, "role.assign", principal_id + ":" + role_id, "success", now)

    def revoke_role(self, context: AdminContext, principal_id: str, role_id: str) -> None:
        self._admin(context, "identity.assignments.manage")
        self._valid_id(principal_id, "principal")
        self._valid_id(role_id, "role")
        now = int(self.clock())
        with self._connect() as db:
            changed = db.execute(
                """UPDATE identity_principal_roles SET revoked_at=?
                WHERE tenant_id=? AND principal_id=? AND role_id=? AND revoked_at IS NULL""",
                (now, context.tenant_id, principal_id, role_id),
            ).rowcount
            self._audit(db, context, "role.revoke", principal_id + ":" + role_id,
                        "success" if changed else "not_found", now)

    def authorize(self, *, tenant_id: str, principal_id: str, permission: str) -> AuthorizationDecision:
        self._valid_id(tenant_id, "tenant")
        self._valid_id(principal_id, "principal")
        if not isinstance(permission, str) or not _PERMISSION.fullmatch(permission):
            return AuthorizationDecision(False, "invalid_permission", principal_id, tenant_id, str(permission))
        now = int(self.clock())
        with self._connect() as db:
            principal = db.execute(
                "SELECT status FROM identity_principals WHERE tenant_id=? AND principal_id=?",
                (tenant_id, principal_id),
            ).fetchone()
            if principal is None:
                decision = AuthorizationDecision(False, "principal_not_enrolled", principal_id, tenant_id, permission)
            elif principal["status"] != "active":
                decision = AuthorizationDecision(False, "principal_disabled", principal_id, tenant_id, permission)
            else:
                rows = db.execute(
                    """SELECT a.role_id FROM identity_principal_roles a
                    JOIN identity_role_permissions p
                      ON p.tenant_id=a.tenant_id AND p.role_id=a.role_id
                    WHERE a.tenant_id=? AND a.principal_id=? AND a.revoked_at IS NULL
                      AND (a.expires_at IS NULL OR a.expires_at>?) AND p.permission=?
                    ORDER BY a.role_id""",
                    (tenant_id, principal_id, now, permission),
                ).fetchall()
                roles = tuple(row["role_id"] for row in rows)
                decision = AuthorizationDecision(bool(roles), "granted" if roles else "permission_not_granted",
                                                 principal_id, tenant_id, permission, roles)
            db.execute(
                """INSERT INTO identity_audit
                (occurred_at,tenant_id,actor_id,event_type,target_id,outcome)
                VALUES (?,?,?,?,?,?)""",
                (now, tenant_id, principal_id, "authorization.check", permission,
                 decision.reason),
            )
        return decision

    def list_roles(self, *, tenant_id: str, principal_id: str) -> tuple[str, ...]:
        self._valid_id(tenant_id, "tenant")
        self._valid_id(principal_id, "principal")
        now = int(self.clock())
        with self._connect() as db:
            rows = db.execute(
                """SELECT a.role_id FROM identity_principal_roles a
                JOIN identity_principals u
                  ON u.tenant_id=a.tenant_id AND u.principal_id=a.principal_id
                WHERE a.tenant_id=? AND a.principal_id=? AND u.status='active'
                  AND a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>?)
                ORDER BY a.role_id""",
                (tenant_id, principal_id, now),
            ).fetchall()
        return tuple(row["role_id"] for row in rows)

    def list_principals(self, context: AdminContext, *, limit: int = 100) -> tuple[dict, ...]:
        """List principals in the administrator's tenant only."""
        self._admin(context, "identity.principals.read")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise IdentityAuthorizationError("invalid_principal_limit")
        with self._connect() as db:
            rows = db.execute(
                """SELECT principal_id,status,created_at,updated_at
                FROM identity_principals WHERE tenant_id=?
                ORDER BY principal_id LIMIT ?""",
                (context.tenant_id, limit),
            ).fetchall()
        return tuple(dict(row) for row in rows)

    def list_role_definitions(self, context: AdminContext, *, limit: int = 100) -> tuple[dict, ...]:
        """List tenant-local roles and their exact permission grants."""
        self._admin(context, "identity.roles.read")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise IdentityAuthorizationError("invalid_role_limit")
        with self._connect() as db:
            rows = db.execute(
                """SELECT role_id,display_name,description,created_at,created_by
                FROM identity_roles WHERE tenant_id=? ORDER BY role_id LIMIT ?""",
                (context.tenant_id, limit),
            ).fetchall()
            result = []
            for row in rows:
                permissions = db.execute(
                    """SELECT permission FROM identity_role_permissions
                    WHERE tenant_id=? AND role_id=? ORDER BY permission""",
                    (context.tenant_id, row["role_id"]),
                ).fetchall()
                item = dict(row)
                item["permissions"] = tuple(p["permission"] for p in permissions)
                result.append(item)
        return tuple(result)

    def audit_events(self, context: AdminContext, *, limit: int = 100) -> tuple[dict, ...]:
        self._admin(context, "identity.audit.read")
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise IdentityAuthorizationError("invalid_audit_limit")
        with self._connect() as db:
            rows = db.execute(
                """SELECT occurred_at,tenant_id,actor_id,event_type,target_id,outcome
                FROM identity_audit WHERE tenant_id=? ORDER BY event_id DESC LIMIT ?""",
                (context.tenant_id, limit),
            ).fetchall()
        return tuple(dict(row) for row in rows)
