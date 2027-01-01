"""Deterministic, SQLite-backed Agent OS Access Service.

This is an in-process reference implementation, not a production network service.
The host integration must construct authenticated contexts only after validating
its real identity source (OIDC, OS peer credentials, or workload credentials).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Callable, Iterable


class AccessDenied(Exception):
    """Raised when identity, delegation, or policy checks fail."""


@dataclass(frozen=True)
class ProvisioningContext:
    principal_id: str
    tenant_id: str
    authenticated: bool
    can_provision_workloads: bool


@dataclass(frozen=True)
class AuthenticatedUser:
    principal_id: str
    tenant_id: str
    authenticated: bool


@dataclass(frozen=True)
class WorkloadIdentity:
    subject: str
    tenant_id: str
    workload_type: str
    runtime_instance_id: str


@dataclass(frozen=True)
class Operation:
    action: str
    resource_type: str
    resource_id: str

    def as_dict(self) -> dict[str, str]:
        return {
            "action": self.action,
            "resource": {"type": self.resource_type, "id": self.resource_id},
        }


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
    delegation_id: str
    request_id: str


PolicyEvaluator = Callable[[str, str, str, Operation], bool]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("stored timestamp is not timezone-aware")
    return parsed.astimezone(timezone.utc)


def _valid_identifier(value: str, label: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value):
        raise ValueError(f"invalid {label}")


class AccessService:
    """Issues bounded delegation grants and authorizes each execution.

    policy_evaluator is mandatory and is called both when a grant is requested
    and immediately before each operation. It must be deterministic and must
    fail closed (return False or raise) when policy cannot be evaluated.
    """

    def __init__(
        self,
        database: str | Path,
        policy_evaluator: PolicyEvaluator,
        *,
        max_grant_ttl: timedelta = timedelta(minutes=5),
    ) -> None:
        if not callable(policy_evaluator):
            raise ValueError("a deterministic policy_evaluator is required")
        if max_grant_ttl <= timedelta(0) or max_grant_ttl > timedelta(hours=1):
            raise ValueError("max_grant_ttl must be positive and at most one hour")
        self.database = str(database)
        self.policy_evaluator = policy_evaluator
        self.max_grant_ttl = max_grant_ttl
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database, timeout=10, isolation_level="IMMEDIATE")
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS workloads (
                    subject TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    workload_type TEXT NOT NULL,
                    runtime_instance_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS delegations (
                    delegation_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    human_subject TEXT NOT NULL,
                    workload_subject TEXT NOT NULL REFERENCES workloads(subject),
                    task_id TEXT NOT NULL,
                    audience TEXT NOT NULL,
                    allowed_operations TEXT NOT NULL,
                    max_operations INTEGER,
                    policy_version TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked','expired')),
                    operation_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS executions (
                    request_id TEXT PRIMARY KEY,
                    delegation_id TEXT NOT NULL REFERENCES delegations(delegation_id),
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    workload_subject TEXT,
                    task_id TEXT,
                    delegation_id TEXT,
                    request_id TEXT,
                    action TEXT,
                    resource_type TEXT,
                    resource_id TEXT,
                    decision TEXT NOT NULL,
                    reason_code TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_delegations_workload
                    ON delegations(workload_subject, status);
                CREATE INDEX IF NOT EXISTS idx_audit_tenant_time
                    ON audit_events(tenant_id, timestamp);
            """)

    def _audit(
        self, db: sqlite3.Connection, *, event_type: str, tenant_id: str,
        actor_id: str, decision: str, reason_code: str,
        workload_subject: str | None = None, task_id: str | None = None,
        delegation_id: str | None = None, request_id: str | None = None,
        operation: Operation | None = None,
    ) -> None:
        db.execute(
            """INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "aud_" + secrets.token_hex(16), _timestamp(_utcnow()), event_type,
                tenant_id, actor_id, workload_subject, task_id, delegation_id,
                request_id, operation.action if operation else None,
                operation.resource_type if operation else None,
                operation.resource_id if operation else None, decision, reason_code,
            ),
        )

    def register_workload(
        self, provisioner: ProvisioningContext, identity: WorkloadIdentity
    ) -> None:
        """Register a workload after the trusted host adapter authenticates its provisioner."""
        if not provisioner.authenticated or not provisioner.can_provision_workloads:
            raise AccessDenied("workload_provisioning_not_authorized")
        if provisioner.tenant_id != identity.tenant_id:
            raise AccessDenied("tenant_mismatch")
        _valid_identifier(identity.tenant_id, "tenant_id")
        _valid_identifier(identity.runtime_instance_id, "runtime_instance_id")
        if not re.fullmatch(r"workload:[A-Za-z0-9._:-]{1,180}", identity.subject):
            raise ValueError("invalid workload subject")
        if identity.workload_type not in {"agent", "tool_runner", "agent_os_service", "connector"}:
            raise ValueError("unsupported workload_type")
        with self._connect() as db:
            existing = db.execute(
                "SELECT tenant_id, runtime_instance_id FROM workloads WHERE subject = ?",
                (identity.subject,),
            ).fetchone()
            if existing:
                raise AccessDenied("workload_identity_already_registered")
            db.execute(
                """INSERT INTO workloads VALUES (?, ?, ?, ?, 'active', ?)""",
                (identity.subject, identity.tenant_id, identity.workload_type,
                 identity.runtime_instance_id, _timestamp(_utcnow())),
            )
            self._audit(
                db, event_type="workload.registered", tenant_id=identity.tenant_id,
                actor_id=provisioner.principal_id, workload_subject=identity.subject,
                decision="allow", reason_code="provisioning_authorized",
            )

    def issue_delegation(
        self,
        user: AuthenticatedUser,
        workload: WorkloadIdentity,
        *,
        task_id: str,
        audience: str,
        operations: Iterable[Operation],
        policy_version: str,
        ttl: timedelta = timedelta(minutes=3),
        max_operations: int = 20,
    ) -> str:
        if not user.authenticated:
            raise AccessDenied("user_not_authenticated")
        _valid_identifier(user.tenant_id, "tenant_id")
        _valid_identifier(task_id, "task_id")
        if not audience or len(audience) > 256:
            raise ValueError("invalid audience")
        if not policy_version or len(policy_version) > 128:
            raise ValueError("invalid policy_version")
        if ttl <= timedelta(0) or ttl > self.max_grant_ttl:
            raise ValueError("requested delegation lifetime exceeds configured maximum")
        if not 1 <= max_operations <= 10000:
            raise ValueError("max_operations must be between 1 and 10000")
        requested = list(operations)
        if not requested or len(requested) > 64 or len(set(requested)) != len(requested):
            raise ValueError("operations must contain 1..64 unique entries")
        for operation in requested:
            if not re.fullmatch(r"[a-z][a-z0-9_.:-]{1,127}", operation.action):
                raise ValueError("invalid action")
            _valid_identifier(operation.resource_type, "resource_type")
            if not operation.resource_id or len(operation.resource_id) > 256:
                raise ValueError("invalid resource_id")

        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM workloads WHERE subject = ?", (workload.subject,)
            ).fetchone()
            if not row or row["status"] != "active":
                raise AccessDenied("workload_not_active")
            if row["tenant_id"] != user.tenant_id or workload.tenant_id != user.tenant_id:
                raise AccessDenied("tenant_mismatch")
            if row["runtime_instance_id"] != workload.runtime_instance_id:
                raise AccessDenied("workload_runtime_mismatch")
            for operation in requested:
                if not self.policy_evaluator(user.principal_id, workload.subject, user.tenant_id, operation):
                    self._audit(
                        db, event_type="delegation.denied", tenant_id=user.tenant_id,
                        actor_id=user.principal_id, workload_subject=workload.subject,
                        task_id=task_id, decision="deny", reason_code="policy_denied",
                        operation=operation,
                    )
                    db.commit()
                    raise AccessDenied("delegation_policy_denied")

            now = _utcnow()
            delegation_id = "dlg_" + secrets.token_urlsafe(24)
            db.execute(
                """INSERT INTO delegations
                (delegation_id, tenant_id, human_subject, workload_subject, task_id,
                 audience, allowed_operations, max_operations, policy_version,
                 issued_at, expires_at, status, operation_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 0)""",
                (
                    delegation_id, user.tenant_id, user.principal_id, workload.subject,
                    task_id, audience,
                    json.dumps([item.as_dict() for item in requested], sort_keys=True),
                    max_operations, policy_version, _timestamp(now),
                    _timestamp(now + ttl),
                ),
            )
            self._audit(
                db, event_type="delegation.issued", tenant_id=user.tenant_id,
                actor_id=user.principal_id, workload_subject=workload.subject,
                task_id=task_id, delegation_id=delegation_id,
                decision="allow", reason_code="policy_approved",
            )
            return delegation_id

    def authorize_execution(
        self,
        workload: WorkloadIdentity,
        *,
        delegation_id: str,
        audience: str,
        request_id: str,
        operation: Operation,
    ) -> AuthorizationDecision:
        _valid_identifier(request_id, "request_id")
        if not delegation_id.startswith("dlg_") or not audience:
            raise AccessDenied("invalid_delegation_reference")
        with self._connect() as db:
            grant = db.execute(
                "SELECT * FROM delegations WHERE delegation_id = ?", (delegation_id,)
            ).fetchone()
            if not grant:
                raise AccessDenied("delegation_not_found")
            if grant["status"] != "active":
                raise AccessDenied("delegation_not_active")
            now = _utcnow()
            if _parse_timestamp(grant["expires_at"]) <= now:
                db.execute(
                    "UPDATE delegations SET status = 'expired' WHERE delegation_id = ?",
                    (delegation_id,),
                )
                self._audit(
                    db, event_type="delegation.expired", tenant_id=grant["tenant_id"],
                    actor_id=workload.subject, workload_subject=workload.subject,
                    task_id=grant["task_id"], delegation_id=delegation_id,
                    request_id=request_id, decision="deny", reason_code="grant_expired",
                    operation=operation,
                )
                    db.commit()
                raise AccessDenied("delegation_expired")
            if grant["workload_subject"] != workload.subject:
                raise AccessDenied("workload_binding_mismatch")
            if grant["tenant_id"] != workload.tenant_id:
                raise AccessDenied("tenant_mismatch")
            if grant["audience"] != audience:
                raise AccessDenied("audience_mismatch")
            registered = db.execute(
                "SELECT status, tenant_id, runtime_instance_id FROM workloads WHERE subject = ?",
                (workload.subject,),
            ).fetchone()
            if (
                not registered or registered["status"] != "active"
                or registered["tenant_id"] != workload.tenant_id
                or registered["runtime_instance_id"] != workload.runtime_instance_id
            ):
                raise AccessDenied("workload_not_active_or_runtime_mismatch")

            allowed = json.loads(grant["allowed_operations"])
            if not any(
                item["action"] == operation.action
                and item["resource"]["type"] == operation.resource_type
                and item["resource"]["id"] == operation.resource_id
                for item in allowed
            ):
                self._audit(
                    db, event_type="execution.denied", tenant_id=grant["tenant_id"],
                    actor_id=grant["human_subject"], workload_subject=workload.subject,
                    task_id=grant["task_id"], delegation_id=delegation_id,
                    request_id=request_id, decision="deny", reason_code="scope_mismatch",
                    operation=operation,
                )
                    db.commit()
                raise AccessDenied("operation_outside_delegation_scope")
            if grant["max_operations"] is not None and grant["operation_count"] >= grant["max_operations"]:
                raise AccessDenied("delegation_operation_limit_reached")
            if not self.policy_evaluator(
                grant["human_subject"], workload.subject, grant["tenant_id"], operation
            ):
                self._audit(
                    db, event_type="execution.denied", tenant_id=grant["tenant_id"],
                    actor_id=grant["human_subject"], workload_subject=workload.subject,
                    task_id=grant["task_id"], delegation_id=delegation_id,
                    request_id=request_id, decision="deny", reason_code="policy_denied",
                    operation=operation,
                )
                    db.commit()
                raise AccessDenied("execution_policy_denied")

            try:
                db.execute(
                    """INSERT INTO executions VALUES (?, ?, ?, ?, ?, 'allow', ?)""",
                    (request_id, delegation_id, operation.action,
                     operation.resource_type, operation.resource_id, _timestamp(now)),
                )
            except sqlite3.IntegrityError as exc:
                raise AccessDenied("request_id_replay") from exc
            db.execute(
                "UPDATE delegations SET operation_count = operation_count + 1 WHERE delegation_id = ?",
                (delegation_id,),
            )
            self._audit(
                db, event_type="execution.authorized", tenant_id=grant["tenant_id"],
                actor_id=grant["human_subject"], workload_subject=workload.subject,
                task_id=grant["task_id"], delegation_id=delegation_id,
                request_id=request_id, decision="allow", reason_code="scope_and_policy_valid",
                operation=operation,
            )
            return AuthorizationDecision(True, "scope_and_policy_valid", delegation_id, request_id)

    def revoke_delegation(
        self, *, delegation_id: str, actor_id: str, tenant_id: str,
        is_administrator: bool = False,
    ) -> None:
        with self._connect() as db:
            grant = db.execute(
                "SELECT * FROM delegations WHERE delegation_id = ?", (delegation_id,)
            ).fetchone()
            if not grant or grant["tenant_id"] != tenant_id:
                raise AccessDenied("delegation_not_found")
            if actor_id != grant["human_subject"] and not is_administrator:
                raise AccessDenied("revocation_not_authorized")
            if grant["status"] != "active":
                return
            db.execute(
                "UPDATE delegations SET status = 'revoked' WHERE delegation_id = ?",
                (delegation_id,),
            )
            self._audit(
                db, event_type="delegation.revoked", tenant_id=tenant_id,
                actor_id=actor_id, workload_subject=grant["workload_subject"],
                task_id=grant["task_id"], delegation_id=delegation_id,
                decision="allow", reason_code="revoked_by_authorized_principal",
            )

    def list_audit_events(self, *, tenant_id: str, limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY timestamp DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(row) for row in rows]
