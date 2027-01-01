"""Tenant-scoped SCIM 2.0 User and Group provisioning adapters.

SCIM credentials are opaque bearer secrets stored as SHA-256 digests. Group-to-role
mapping is deployment-owned and never inferred from untrusted SCIM resource payloads.
"""
from __future__ import annotations

from http import HTTPStatus
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
import unicodedata
import uuid
from typing import Callable
from urllib.parse import parse_qs

from .identity import AdminContext, IdentityAuthorizationError, IdentityAuthorizationService
from .lifecycle import IdentityLifecycleService

_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
_MAX_BODY = 16 * 1024
_LOG = logging.getLogger(__name__)
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@|/-]{0,254}$")


def _valid_display_name(value: object) -> bool:
    """Accept human-readable Unicode labels while rejecting controls and excess length."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 256
        and bool(value.strip())
        and not any(unicodedata.category(char) in {"Cc", "Cs"} for char in value)
    )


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
                    credential_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS scim_role_outbox (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    actions_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','processing','completed')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    available_at INTEGER NOT NULL,
                    lease_until INTEGER,
                    created_at INTEGER NOT NULL,
                    completed_at INTEGER,
                    last_error_code TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_scim_role_outbox_due
                  ON scim_role_outbox(status, available_at, lease_until);
                CREATE TABLE IF NOT EXISTS scim_reconciliation_worker_runs (
                    run_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    started_at INTEGER NOT NULL,
                    finished_at INTEGER NOT NULL,
                    attempted_count INTEGER NOT NULL,
                    succeeded_count INTEGER NOT NULL,
                    failed_count INTEGER NOT NULL,
                    outcome TEXT NOT NULL CHECK(outcome IN ('success','partial','failure'))
                );
                CREATE INDEX IF NOT EXISTS idx_scim_worker_runs_tenant_time
                  ON scim_reconciliation_worker_runs(tenant_id, finished_at DESC);
                CREATE TABLE IF NOT EXISTS scim_reconciliation_admin_audit (
                    audit_id TEXT PRIMARY KEY,
                    occurred_at INTEGER NOT NULL,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    operation TEXT NOT NULL CHECK(operation IN ('requeue')),
                    outcome TEXT NOT NULL CHECK(outcome IN ('accepted'))
                );
                CREATE INDEX IF NOT EXISTS idx_scim_reconciliation_admin_audit_tenant_time
                  ON scim_reconciliation_admin_audit(tenant_id, occurred_at, audit_id);
                CREATE TABLE IF NOT EXISTS scim_audit_events (
                    event_id TEXT PRIMARY KEY,
                    occurred_at INTEGER NOT NULL,
                    tenant_id TEXT NOT NULL,
                    credential_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL CHECK(resource_type IN ('User','Group')),
                    resource_id TEXT,
                    operation TEXT NOT NULL CHECK(operation IN ('create','replace','patch','deactivate','delete')),
                    outcome TEXT NOT NULL CHECK(outcome IN ('success','denied','invalid','conflict','error')),
                    http_status INTEGER NOT NULL,
                    correlation_id TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scim_audit_tenant_time
                  ON scim_audit_events(tenant_id, occurred_at, event_id);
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
        with self._connect() as db:
            credential_columns = {row["name"] for row in db.execute("PRAGMA table_info(scim_credentials)")}
            if "credential_id" not in credential_columns:
                db.execute("ALTER TABLE scim_credentials ADD COLUMN credential_id TEXT")
                rows = db.execute("SELECT token_digest FROM scim_credentials WHERE credential_id IS NULL").fetchall()
                for row in rows:
                    db.execute("UPDATE scim_credentials SET credential_id=? WHERE token_digest=?",
                               (str(uuid.uuid4()), row["token_digest"]))
                db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_scim_credentials_id ON scim_credentials(credential_id)")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(scim_users)")}
            if "name_json" not in columns:
                db.execute("ALTER TABLE scim_users ADD COLUMN name_json TEXT NOT NULL DEFAULT '{}'")
            if "emails_json" not in columns:
                db.execute("ALTER TABLE scim_users ADD COLUMN emails_json TEXT NOT NULL DEFAULT '[]'")
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=5.0, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def _insert_audit(self, db, tenant_id, credential_id, resource_type, resource_id, operation, correlation_id, *, outcome="success", http_status=200):
        if not isinstance(credential_id, str) or not _ID.fullmatch(credential_id):
            raise ValueError("invalid_scim_credential_id")
        if not isinstance(correlation_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", correlation_id):
            raise ValueError("invalid_scim_correlation_id")
        db.execute(
            "INSERT INTO scim_audit_events VALUES (?,?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), int(self.clock()), tenant_id, credential_id, resource_type,
             resource_id, operation, outcome, http_status, correlation_id),
        )

    def record_failed_mutation(self, tenant_id, credential_id, resource_type, resource_id, operation, correlation_id, status):
        outcome = "denied" if status in (401, 403) else "conflict" if status == 409 else "invalid" if 400 <= status < 500 else "error"
        with self._connect() as db:
            self._insert_audit(
                db, tenant_id, credential_id, resource_type, resource_id,
                operation, correlation_id, outcome=outcome, http_status=status,
            )

    def list_audit_events(self, tenant_id, *, start=1, count=100):
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        if type(start) is not int or type(count) is not int or not 1 <= start <= 1000000 or not 1 <= count <= 200:
            raise ValueError("invalid_audit_pagination")
        with self._connect() as db:
            rows = db.execute(
                "SELECT event_id,occurred_at,tenant_id,credential_id,resource_type,resource_id,operation,outcome,http_status,correlation_id "
                "FROM scim_audit_events WHERE tenant_id=? ORDER BY occurred_at,event_id LIMIT ? OFFSET ?",
                (tenant_id, count, start - 1),
            ).fetchall()
            total = db.execute("SELECT COUNT(*) FROM scim_audit_events WHERE tenant_id=?", (tenant_id,)).fetchone()[0]
        return tuple(dict(row) for row in rows), total

    def enqueue_role_reconciliation(self, db, tenant_id, group_id, actions):
        """Persist bounded, idempotent RBAC deltas in the SCIM mutation transaction."""
        if not actions:
            return None
        if not isinstance(actions, list) or len(actions) > 1000:
            raise ValueError("invalid_reconciliation_actions")
        normalized = []
        for action in actions:
            if (not isinstance(action, dict) or set(action) != {"action", "principal_id", "role_id"}
                    or action["action"] not in {"assign", "revoke"}
                    or not isinstance(action["principal_id"], str) or not _ID.fullmatch(action["principal_id"])
                    or not isinstance(action["role_id"], str) or not _ID.fullmatch(action["role_id"])):
                raise ValueError("invalid_reconciliation_action")
            normalized.append(action)
        event_id = str(uuid.uuid4())
        now = int(self.clock())
        db.execute(
            """INSERT INTO scim_role_outbox
            (event_id,tenant_id,group_id,actions_json,status,attempts,available_at,created_at)
            VALUES (?,?,?,?, 'pending',0,?,?)""",
            (event_id, tenant_id, group_id, json.dumps(normalized, separators=(",", ":")), now, now),
        )
        return event_id

    def claim_role_reconciliation(self, tenant_id, *, lease_seconds=60):
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ValueError("invalid_outbox_lease")
        now = int(self.clock())
        with self._connect() as db:
            row = db.execute(
                """SELECT * FROM scim_role_outbox
                WHERE tenant_id=? AND ((status='pending' AND available_at<=?)
                   OR (status='processing' AND lease_until<=?))
                ORDER BY created_at,event_id LIMIT 1""",
                (tenant_id, now, now),
            ).fetchone()
            if row is None:
                return None
            changed = db.execute(
                """UPDATE scim_role_outbox SET status='processing',lease_until=?
                WHERE event_id=? AND tenant_id=? AND ((status='pending' AND available_at<=?)
                  OR (status='processing' AND lease_until<=?))""",
                (now + lease_seconds, row["event_id"], tenant_id, now, now),
            ).rowcount
            if changed != 1:
                return None
            return dict(row)

    def complete_role_reconciliation(self, event_id):
        with self._connect() as db:
            return db.execute(
                """UPDATE scim_role_outbox SET status='completed',completed_at=?,
                lease_until=NULL,last_error_code=NULL
                WHERE event_id=? AND status='processing'""",
                (int(self.clock()), event_id),
            ).rowcount == 1

    def retry_role_reconciliation(self, event_id, attempts, error_code="reconciliation_failed"):
        if not isinstance(error_code, str) or not re.fullmatch(r"[a-z_]{1,64}", error_code):
            error_code = "reconciliation_failed"
        delay = min(3600, 2 ** min(max(int(attempts), 1), 10))
        with self._connect() as db:
            return db.execute(
                """UPDATE scim_role_outbox SET status='pending',attempts=attempts+1,
                available_at=?,lease_until=NULL,last_error_code=?
                WHERE event_id=? AND status='processing'""",
                (int(self.clock()) + delay, error_code, event_id),
            ).rowcount == 1

    def role_reconciliation_status(self, tenant_id, *, limit=100):
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("invalid_outbox_limit")
        with self._connect() as db:
            rows = db.execute(
                """SELECT event_id,group_id,status,attempts,available_at,created_at,
                completed_at,last_error_code FROM scim_role_outbox
                WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""",
                (tenant_id, limit),
            ).fetchall()
        return tuple(dict(row) for row in rows)


    def role_reconciliation_summary(self, tenant_id):
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        now = int(self.clock())
        with self._connect() as db:
            rows = db.execute(
                """SELECT status,COUNT(*) AS count,
                SUM(CASE WHEN status='processing' AND lease_until<=? THEN 1 ELSE 0 END) AS stale
                FROM scim_role_outbox WHERE tenant_id=? GROUP BY status""",
                (now, tenant_id),
            ).fetchall()
        summary = {"pending": 0, "processing": 0, "completed": 0, "stale_processing": 0}
        for row in rows:
            summary[row["status"]] = row["count"]
            if row["status"] == "processing":
                summary["stale_processing"] = row["stale"] or 0
        return summary

    def record_reconciliation_worker_run(
        self, tenant_id, *, started_at, finished_at,
        attempted_count, succeeded_count, failed_count,
    ):
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        values = (started_at, finished_at, attempted_count, succeeded_count, failed_count)
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("invalid_worker_run_metrics")
        if finished_at < started_at or succeeded_count + failed_count != attempted_count:
            raise ValueError("invalid_worker_run_metrics")
        outcome = "success" if failed_count == 0 else ("partial" if succeeded_count else "failure")
        with self._connect() as db:
            db.execute(
                """INSERT INTO scim_reconciliation_worker_runs
                (run_id,tenant_id,started_at,finished_at,attempted_count,
                 succeeded_count,failed_count,outcome)
                VALUES (?,?,?,?,?,?,?,?)""",
                (str(uuid.uuid4()), tenant_id, started_at, finished_at,
                 attempted_count, succeeded_count, failed_count, outcome),
            )

    def role_reconciliation_observability(self, tenant_id):
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        now = int(self.clock())
        with self._connect() as db:
            backlog = db.execute(
                """SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending,
                   SUM(CASE WHEN status='processing' THEN 1 ELSE 0 END) AS processing,
                   SUM(CASE WHEN status='processing' AND lease_until<=? THEN 1 ELSE 0 END) AS stale_processing,
                   SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) AS completed,
                   MAX(CASE WHEN status='pending' THEN created_at END) AS oldest_pending_at,
                   MAX(attempts) AS max_attempts,
                   SUM(CASE WHEN status='pending' AND attempts>0 THEN 1 ELSE 0 END) AS retrying
                   FROM scim_role_outbox WHERE tenant_id=?""",
                (now, tenant_id),
            ).fetchone()
            last_run = db.execute(
                """SELECT started_at,finished_at,attempted_count,succeeded_count,
                   failed_count,outcome FROM scim_reconciliation_worker_runs
                   WHERE tenant_id=? ORDER BY finished_at DESC LIMIT 1""",
                (tenant_id,),
            ).fetchone()
            totals = db.execute(
                """SELECT COALESCE(SUM(attempted_count),0) AS attempted,
                   COALESCE(SUM(succeeded_count),0) AS succeeded,
                   COALESCE(SUM(failed_count),0) AS failed
                   FROM scim_reconciliation_worker_runs WHERE tenant_id=?""",
                (tenant_id,),
            ).fetchone()
        oldest = backlog["oldest_pending_at"]
        run = dict(last_run) if last_run else None
        return {
            "backlog_total": backlog["total"] or 0,
            "pending": backlog["pending"] or 0,
            "processing": backlog["processing"] or 0,
            "stale_processing": backlog["stale_processing"] or 0,
            "completed": backlog["completed"] or 0,
            "retrying": backlog["retrying"] or 0,
            "max_attempts": backlog["max_attempts"] or 0,
            "oldest_pending_age_seconds": max(0, now - oldest) if oldest is not None else 0,
            "last_worker_run": run,
            "worker_heartbeat_age_seconds": max(0, now - run["finished_at"]) if run else None,
            "last_run_duration_seconds": max(0, run["finished_at"] - run["started_at"]) if run else None,
            "worker_events_attempted_total": totals["attempted"],
            "worker_events_succeeded_total": totals["succeeded"],
            "worker_events_failed_total": totals["failed"],
        }

    def requeue_role_reconciliation(self, tenant_id, event_id, actor_id):
        if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
            raise ValueError("invalid_tenant_id")
        if not isinstance(actor_id, str) or not _ID.fullmatch(actor_id):
            raise ValueError("invalid_actor_id")
        if not isinstance(event_id, str) or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            event_id,
        ):
            raise ValueError("invalid_event_id")
        now = int(self.clock())
        with self._connect() as db:
            changed = db.execute(
                """UPDATE scim_role_outbox
                SET status='pending',available_at=?,lease_until=NULL,last_error_code=NULL
                WHERE tenant_id=? AND event_id=? AND (
                    status='pending' OR (status='processing' AND lease_until<=?)
                )""",
                (now, tenant_id, event_id, now),
            ).rowcount
            if changed == 1:
                db.execute(
                    """INSERT INTO scim_reconciliation_admin_audit
                    (audit_id,occurred_at,tenant_id,actor_id,event_id,operation,outcome)
                    VALUES (?,?,?,?,?,'requeue','accepted')""",
                    (str(uuid.uuid4()), now, tenant_id, actor_id, event_id),
                )
        return changed == 1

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
                "INSERT INTO scim_credentials(token_digest,credential_id,tenant_id,scopes,created_at,revoked_at) VALUES (?,?,?,?,?,NULL)",
                (digest, str(uuid.uuid4()), tenant_id, scope_value, int(self.clock())),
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
                "INSERT INTO scim_credentials(token_digest,credential_id,tenant_id,scopes,created_at,revoked_at) VALUES (?,?,?,?,?,NULL)",
                (digest, str(uuid.uuid4()), tenant_id, " ".join(sorted(set(scopes))), int(self.clock())),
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

    def authenticate_with_id(self, token: str, scope: str):
        if not isinstance(token, str) or not token or len(token) > 256:
            raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as db:
            row = db.execute(
                "SELECT tenant_id,scopes,credential_id FROM scim_credentials WHERE token_digest=? AND revoked_at IS NULL",
                (digest,),
            ).fetchone()
        if row is None or scope not in row["scopes"].split():
            raise SCIMError(401, "invalidToken", "A valid SCIM bearer token is required")
        return row["tenant_id"], row["credential_id"]

    def authenticate(self, token: str, scope: str):
        return self.authenticate_with_id(token, scope)[0]

    def create_user(self, tenant_id, external_id, user_name, display_name, active, name=None, emails=None, *, audit=None):
        now = int(self.clock())
        resource_id = str(uuid.uuid4())
        with self._connect() as db:
            db.execute(
                """INSERT INTO scim_users
                (resource_id,tenant_id,external_id,user_name,display_name,active,created_at,updated_at,name_json,emails_json)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (resource_id, tenant_id, external_id, user_name, display_name,
                 int(active), now, now, json.dumps(name or {}, separators=(",", ":")),
                 json.dumps(emails or [], separators=(",", ":"))),
            )
            if audit:
                self._insert_audit(db, tenant_id, audit["credential_id"], "User", resource_id,
                                   "create", audit["correlation_id"], http_status=201)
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

    def update_user(self, tenant_id, resource_id, user_name, display_name, active, name=None, emails=None, *, audit=None):
        with self._connect() as db:
            changed = db.execute(
                """UPDATE scim_users SET user_name=?,display_name=?,active=?,updated_at=?,name_json=?,emails_json=?
                WHERE tenant_id=? AND resource_id=?""",
                (user_name, display_name, int(active), int(self.clock()),
                 json.dumps(name or {}, separators=(",", ":")),
                 json.dumps(emails or [], separators=(",", ":")), tenant_id, resource_id),
            ).rowcount
            if changed == 1 and audit:
                self._insert_audit(db, tenant_id, audit["credential_id"], "User", resource_id,
                                   audit["operation"], audit["correlation_id"],
                                   http_status=204 if audit["operation"] == "deactivate" else 200)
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


    def create_group(self, tenant_id, external_id, display_name):
        now = int(self.clock())
        resource_id = str(uuid.uuid4())
        with self._connect() as db:
            db.execute(
                "INSERT INTO scim_groups VALUES (?,?,?,?,?,?)",
                (resource_id, tenant_id, external_id, display_name, now, now),
            )
        return resource_id

    def create_group_with_members(self, tenant_id, external_id, display_name, user_ids, *, audit=None, reconciliation_actions=None):
        """Atomically create a Group and validate/persist its tenant-local members."""
        if len(set(user_ids)) != len(user_ids):
            raise SCIMError(400, "uniqueness", "Duplicate group member")
        now = int(self.clock())
        resource_id = str(uuid.uuid4())
        with self._connect() as db:
            for user_id in user_ids:
                exists = db.execute(
                    "SELECT 1 FROM scim_users WHERE tenant_id=? AND resource_id=?",
                    (tenant_id, user_id),
                ).fetchone()
                if exists is None:
                    raise SCIMError(400, "invalidValue", "Group members must reference users in the same tenant")
            db.execute(
                "INSERT INTO scim_groups VALUES (?,?,?,?,?,?)",
                (resource_id, tenant_id, external_id, display_name, now, now),
            )
            db.executemany(
                "INSERT INTO scim_group_members VALUES (?,?,?)",
                [(tenant_id, resource_id, user_id) for user_id in user_ids],
            )
            if audit:
                self._insert_audit(db, tenant_id, audit["credential_id"], "Group", resource_id,
                                   "create", audit["correlation_id"], http_status=201)
            self.enqueue_role_reconciliation(db, tenant_id, resource_id, reconciliation_actions or [])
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
            total = db.execute(
                f"SELECT COUNT(*) FROM scim_groups WHERE {clause}", tuple(params)
            ).fetchone()[0]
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
            db.execute(
                "DELETE FROM scim_group_members WHERE tenant_id=? AND group_id=?",
                (tenant_id, group_id),
            )
            db.executemany(
                "INSERT INTO scim_group_members VALUES (?,?,?)",
                [(tenant_id, group_id, user_id) for user_id in user_ids],
            )
            db.execute(
                "UPDATE scim_groups SET updated_at=? WHERE tenant_id=? AND resource_id=?",
                (int(self.clock()), tenant_id, group_id),
            )

    def update_group(self, tenant_id, group_id, display_name, user_ids, *, audit=None, reconciliation_actions=None):
        """Atomically replace a Group display name and tenant-local membership."""
        if len(set(user_ids)) != len(user_ids):
            raise SCIMError(400, "uniqueness", "Duplicate group member")
        with self._connect() as db:
            exists = db.execute(
                "SELECT 1 FROM scim_groups WHERE tenant_id=? AND resource_id=?",
                (tenant_id, group_id),
            ).fetchone()
            if exists is None:
                raise SCIMError(404, "noTarget", "Group not found")
            for user_id in user_ids:
                user = db.execute(
                    "SELECT 1 FROM scim_users WHERE tenant_id=? AND resource_id=?",
                    (tenant_id, user_id),
                ).fetchone()
                if user is None:
                    raise SCIMError(400, "invalidValue", "Group members must reference users in the same tenant")
            db.execute(
                "UPDATE scim_groups SET display_name=?,updated_at=? WHERE tenant_id=? AND resource_id=?",
                (display_name, int(self.clock()), tenant_id, group_id),
            )
            db.execute(
                "DELETE FROM scim_group_members WHERE tenant_id=? AND group_id=?",
                (tenant_id, group_id),
            )
            db.executemany(
                "INSERT INTO scim_group_members VALUES (?,?,?)",
                [(tenant_id, group_id, user_id) for user_id in user_ids],
            )
            if audit:
                self._insert_audit(db, tenant_id, audit["credential_id"], "Group", group_id,
                                   audit["operation"], audit["correlation_id"], http_status=200)
            self.enqueue_role_reconciliation(db, tenant_id, group_id, reconciliation_actions or [])

    def delete_group(self, tenant_id, group_id, *, audit=None, reconciliation_actions=None):
        with self._connect() as db:
            changed = db.execute(
                "DELETE FROM scim_groups WHERE tenant_id=? AND resource_id=?",
                (tenant_id, group_id),
            ).rowcount
            if changed == 1 and audit:
                self._insert_audit(db, tenant_id, audit["credential_id"], "Group", group_id,
                                   "delete", audit["correlation_id"], http_status=204)
            if changed == 1:
                self.enqueue_role_reconciliation(db, tenant_id, group_id, reconciliation_actions or [])
        return changed == 1


class SCIMRoleReconciliationWorker:
    """Retryable idempotent bridge from committed SCIM group changes to RBAC."""

    def __init__(self, store, identity):
        self.store = store
        self.identity = identity

    def run_once(self, context, *, limit=25):
        processed = 0
        attempted = 0
        failed = 0
        for _ in range(limit):
            event = self.store.claim_role_reconciliation(context.tenant_id)
            if event is None:
                break
            attempted += 1
            try:
                actions = json.loads(event["actions_json"])
                if not isinstance(actions, list) or len(actions) > 1000:
                    raise ValueError("invalid_outbox_payload")
                for action in actions:
                    if action["action"] == "assign":
                        self.identity.assign_role(context, action["principal_id"], action["role_id"])
                    elif action["action"] == "revoke":
                        self.identity.revoke_role(context, action["principal_id"], action["role_id"])
                    else:
                        raise ValueError("invalid_outbox_action")
                if not self.store.complete_role_reconciliation(event["event_id"]):
                    raise RuntimeError("outbox_completion_lost")
                processed += 1
            except Exception:
                failed += 1
                self.store.retry_role_reconciliation(
                    event["event_id"], event["attempts"] + 1,
                )
        self.last_run_stats = {
            "attempted_count": attempted,
            "succeeded_count": processed,
            "failed_count": failed,
        }
        return processed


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
    def _normalize_name(value):
        if value is None:
            return {}
        allowed = {"formatted", "familyName", "givenName", "middleName", "honorificPrefix", "honorificSuffix"}
        if not isinstance(value, dict) or set(value) - allowed:
            raise SCIMError(400, "invalidValue", "name must be a SCIM Name object")
        normalized = {}
        for key, item in value.items():
            if not isinstance(item, str) or len(item) > 256 or any(unicodedata.category(c) in {"Cc", "Cs"} for c in item):
                raise SCIMError(400, "invalidValue", "SCIM name attributes must be bounded strings")
            normalized[key] = item
        return normalized

    @staticmethod
    def _normalize_emails(value):
        if value is None:
            return []
        if not isinstance(value, list) or len(value) > 10:
            raise SCIMError(400, "invalidValue", "emails must be a bounded multi-valued array")
        normalized = []
        for item in value:
            if not isinstance(item, dict) or set(item) - {"value", "type", "primary", "display"}:
                raise SCIMError(400, "invalidValue", "Each email must be a SCIM email object")
            address = item.get("value")
            if (not isinstance(address, str) or len(address) > 320 or "@" not in address
                    or any(c.isspace() or unicodedata.category(c) in {"Cc", "Cs"} for c in address)):
                raise SCIMError(400, "invalidValue", "Email value is invalid")
            entry = {"value": address}
            for key in ("type", "display"):
                if key in item:
                    if not isinstance(item[key], str) or len(item[key]) > 256:
                        raise SCIMError(400, "invalidValue", "Email metadata must be bounded strings")
                    entry[key] = item[key]
            if "primary" in item:
                if type(item["primary"]) is not bool:
                    raise SCIMError(400, "invalidValue", "Email primary must be boolean")
                entry["primary"] = item["primary"]
            normalized.append(entry)
        return normalized

    @staticmethod
    def _user_fields(body, *, partial=False):
        allowed = {"schemas", "externalId", "userName", "displayName", "active", "name", "emails", "meta", "id"}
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
        name = SCIMUserAPI._normalize_name(body.get("name"))
        emails = SCIMUserAPI._normalize_emails(body.get("emails"))
        return external_id, user_name, display_name.strip(), active, name, emails

    @staticmethod
    def _resource(row):
        try:
            name = json.loads(row.get("name_json") or "{}")
            emails = json.loads(row.get("emails_json") or "[]")
        except (TypeError, ValueError):
            raise SCIMError(503, "invalidValue", "Stored SCIM User profile is corrupt")
        return {
            "schemas": [_USER_SCHEMA],
            "id": row["resource_id"],
            "externalId": row["external_id"],
            "userName": row["user_name"],
            "displayName": row["display_name"],
            "active": bool(row["active"]),
            "name": name,
            "emails": emails,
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
            tenant, credential_id = self.credentials.authenticate_with_id(auth[7:], scope)
            correlation_id = str(uuid.uuid4())
            audit = {"credential_id": credential_id, "correlation_id": correlation_id}
            resource_type = "User"
            audit_operation = {"POST": "create", "PUT": "replace", "PATCH": "patch", "DELETE": "deactivate"}.get(method, "patch")
            resource_id = path.rsplit("/", 1)[-1] if path != "/scim/v2/Users" else None
            original_start_response = start_response
            def correlated_start_response(status, headers, exc_info=None):
                response_headers = list(headers)
                response_headers.append(("X-Correlation-ID", correlation_id))
                if exc_info is None:
                    return original_start_response(status, response_headers)
                return original_start_response(status, response_headers, exc_info)
            start_response = correlated_start_response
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
                external_id, user_name, display_name, active, name, emails = self._user_fields(body)
                if self.credentials.get_by_external(tenant, external_id):
                    raise SCIMError(409, "uniqueness", "A user with this externalId already exists")
                self.identity.register_principal(context, user_name)
                resource_id = self.credentials.create_user(tenant, external_id, user_name, display_name, active, name, emails, audit=audit)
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
                    self.credentials.update_user(tenant, resource_id, row["user_name"], row["display_name"], False,
                                                 json.loads(row.get("name_json") or "{}"),
                                                 json.loads(row.get("emails_json") or "[]"),
                                                 audit={**audit, "operation": "deactivate"})
                    return self._response(start_response, 204, {})
                if method == "PATCH":
                    body = self._body(environ)
                    if body.get("schemas") != ["urn:ietf:params:scim:api:messages:2.0:PatchOp"] or set(body) != {"schemas", "Operations"}:
                        raise SCIMError(400, "invalidSyntax", "SCIM PatchOp schema and Operations are required")
                    operations = body.get("Operations")
                    if not isinstance(operations, list) or not 1 <= len(operations) <= 20:
                        raise SCIMError(400, "invalidSyntax", "Between one and twenty SCIM operations are required")
                    active, display_name = bool(row["active"]), row["display_name"]
                    name = json.loads(row.get("name_json") or "{}")
                    emails = json.loads(row.get("emails_json") or "[]")
                    for operation in operations:
                        if not isinstance(operation, dict) or set(operation) not in ({"op", "path", "value"}, {"op", "path"}):
                            raise SCIMError(400, "invalidSyntax", "Each operation requires op and path, with value except for remove")
                        op_name, path_value = operation["op"], operation["path"]
                        value = operation.get("value")
                        if not isinstance(op_name, str) or not isinstance(path_value, str):
                            raise SCIMError(400, "invalidSyntax", "Operation name and path must be strings")
                        op_name, path_value = op_name.lower(), path_value
                        if op_name not in {"add", "replace", "remove"}:
                            raise SCIMError(400, "invalidSyntax", "Unsupported SCIM PATCH operation")
                        normalized_path = path_value.lower()
                        if normalized_path == "active":
                            if op_name == "remove":
                                active = True
                            elif type(value) is bool:
                                active = value
                            else:
                                raise SCIMError(400, "invalidValue", "active must be boolean")
                        elif normalized_path == "displayname":
                            if op_name == "remove":
                                display_name = row["user_name"]
                            elif isinstance(value, str) and value.strip() and len(value) <= 256:
                                display_name = value.strip()
                            else:
                                raise SCIMError(400, "invalidValue", "displayName must be a non-empty string of at most 256 characters")
                        elif normalized_path in {"name.givenname", "name.familyname"}:
                            field = "givenName" if normalized_path.endswith("givenname") else "familyName"
                            if op_name == "remove":
                                name.pop(field, None)
                            elif isinstance(value, str) and len(value) <= 256:
                                name[field] = value
                            else:
                                raise SCIMError(400, "invalidValue", "SCIM name attribute must be a bounded string")
                        elif normalized_path == "name":
                            if op_name == "remove":
                                name = {}
                            else:
                                updated_name = self._normalize_name(value)
                                name = {**name, **updated_name} if op_name == "add" else updated_name
                        elif re.fullmatch(r'emails\[type eq "[^"\r\n]{1,64}"\]\.value', path_value, re.IGNORECASE):
                            selector = re.fullmatch(r'emails\[type eq "([^"\r\n]{1,64})"\]\.value', path_value, re.IGNORECASE)
                            email_type = selector.group(1)
                            matches = [index for index, item in enumerate(emails)
                                       if item.get("type", "").casefold() == email_type.casefold()]
                            if op_name == "remove":
                                if not matches:
                                    raise SCIMError(400, "noTarget", "No email matched the PATCH path")
                                emails = [item for index, item in enumerate(emails) if index not in matches]
                            else:
                                if not isinstance(value, str) or not value.strip() or len(value) > 320 or any(
                                    unicodedata.category(char) in {"Cc", "Cs"} for char in value
                                ):
                                    raise SCIMError(400, "invalidValue", "Email value must be a bounded string")
                                if matches:
                                    emails[matches[0]] = {**emails[matches[0]], "value": value.strip()}
                                elif op_name == "add":
                                    emails.append({"value": value.strip(), "type": email_type})
                                else:
                                    raise SCIMError(400, "noTarget", "No email matched the PATCH path")
                                emails = self._normalize_emails(emails)
                        elif normalized_path == "emails":
                            if op_name == "remove":
                                emails = []
                            else:
                                if isinstance(value, dict):
                                    incoming_emails = self._normalize_emails([value])
                                else:
                                    incoming_emails = self._normalize_emails(value)
                                emails = self._normalize_emails(emails + incoming_emails) if op_name == "add" else incoming_emails
                        else:
                            raise SCIMError(400, "invalidPath", "Unsupported SCIM User PATCH path")
                    self.lifecycle.set_principal_status(context, row["user_name"], "active" if active else "disabled")
                    self.credentials.update_user(tenant, resource_id, row["user_name"], display_name, active, name, emails,
                                                  audit={**audit, "operation": "deactivate" if not active else "patch"})
                    return self._response(start_response, 200, self._resource(self.credentials.get_user(tenant, resource_id)))
                body = self._body(environ)
                external_id, user_name, display_name, active, name, emails = self._user_fields(body)
                if external_id != row["external_id"]:
                    raise SCIMError(400, "mutability", "externalId is immutable")
                if user_name != row["user_name"]:
                    raise SCIMError(400, "mutability", "userName is immutable after provisioning")
                self.lifecycle.set_principal_status(context, user_name, "active" if active else "disabled")
                self.credentials.update_user(tenant, resource_id, user_name, display_name, active, name, emails,
                                              audit={**audit, "operation": "deactivate" if not active else "replace"})
                return self._response(start_response, 200, self._resource(self.credentials.get_user(tenant, resource_id)))
            return self._response(start_response, 405, {"detail": "Method not allowed"})
        except SCIMError as exc:
            if "tenant" in locals() and "audit" in locals() and audit_operation in {"create", "replace", "patch", "deactivate", "delete"}:
                try:
                    self.credentials.record_failed_mutation(
                        tenant, credential_id, resource_type, resource_id, audit_operation,
                        correlation_id, exc.status,
                    )
                except Exception:
                    _LOG.error("SCIM failure audit write failed")
                    exc = SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable")
            return self._error(start_response, exc)
        except (ValueError, TypeError):
            error = SCIMError(400, "invalidValue", "Invalid SCIM request")
            if "tenant" in locals() and "audit" in locals():
                try:
                    self.credentials.record_failed_mutation(tenant, credential_id, resource_type, resource_id, audit_operation, correlation_id, 400)
                except Exception:
                    _LOG.error("SCIM failure audit write failed")
                    error = SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable")
            return self._error(start_response, error)
        except IdentityAuthorizationError:
            error = SCIMError(403, "forbidden", "SCIM provisioning is not authorized")
            if "tenant" in locals() and "audit" in locals():
                try:
                    self.credentials.record_failed_mutation(tenant, credential_id, resource_type, resource_id, audit_operation, correlation_id, 403)
                except Exception:
                    _LOG.error("SCIM failure audit write failed")
                    error = SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable")
            return self._error(start_response, error)
        except Exception:
            if "tenant" in locals() and "audit" in locals():
                try:
                    self.credentials.record_failed_mutation(tenant, credential_id, resource_type, resource_id, audit_operation, correlation_id, 500)
                except Exception:
                    _LOG.error("SCIM failure audit write failed")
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
        if any(not _valid_display_name(name) or not _ID.fullmatch(role)
               for name, role in self.role_mappings.items()):
            raise ValueError("invalid trusted SCIM role mapping")
        self.service_principal_id = service_principal_id
        self.reconciliation_worker = SCIMRoleReconciliationWorker(credentials, identity)

    def _mapping_actions(self, old_name, old_members, new_name, new_members):
        actions = []
        old_role = self.role_mappings.get(old_name)
        new_role = self.role_mappings.get(new_name)
        old_users = {member["user_name"] for member in old_members}
        new_users = {member["user_name"] for member in new_members}
        if old_role == new_role:
            if old_role is not None:
                actions.extend({"action": "revoke", "principal_id": user, "role_id": old_role}
                               for user in sorted(old_users - new_users))
                actions.extend({"action": "assign", "principal_id": user, "role_id": old_role}
                               for user in sorted(new_users - old_users))
        else:
            if old_role is not None:
                actions.extend({"action": "revoke", "principal_id": user, "role_id": old_role}
                               for user in sorted(old_users))
            if new_role is not None:
                actions.extend({"action": "assign", "principal_id": user, "role_id": new_role}
                               for user in sorted(new_users))
        return actions

    def _dispatch_reconciliation(self, context):
        self.reconciliation_worker.run_once(context)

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
            tenant, credential_id = self.credentials.authenticate_with_id(auth[7:], scope)
            correlation_id = str(uuid.uuid4())
            audit = {"credential_id": credential_id, "correlation_id": correlation_id}
            resource_type = "Group"
            audit_operation = {"POST": "create", "PUT": "replace", "PATCH": "patch", "DELETE": "delete"}.get(method, "patch")
            resource_id = path.rsplit("/", 1)[-1] if path != "/scim/v2/Groups" else None
            original_start_response = start_response
            def correlated_start_response(status, headers, exc_info=None):
                response_headers = list(headers)
                response_headers.append(("X-Correlation-ID", correlation_id))
                if exc_info is None:
                    return original_start_response(status, response_headers)
                return original_start_response(status, response_headers, exc_info)
            start_response = correlated_start_response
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
                if not isinstance(external_id, str) or not _ID.fullmatch(external_id) or not _valid_display_name(name):
                    raise SCIMError(400, "invalidValue", "Group externalId or displayName is invalid")
                if not isinstance(members, list) or len(members) > 500:
                    raise SCIMError(400, "tooLarge", "Group membership is invalid")
                ids = []
                for member in members:
                    if not isinstance(member, dict) or set(member) != {"value"} or not isinstance(member["value"], str):
                        raise SCIMError(400, "invalidValue", "Each member must contain a user resource value")
                    ids.append(member["value"])
                target_members = [{"user_name": self.credentials.get_user(tenant, user_id)["user_name"]} for user_id in ids]
                actions = self._mapping_actions(None, (), name, target_members)
                group_id = self.credentials.create_group_with_members(
                    tenant, external_id, name, ids, audit=audit, reconciliation_actions=actions,
                )
                row = self.credentials.get_group(tenant, group_id)
                self._dispatch_reconciliation(context)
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
                    actions = self._mapping_actions(old["display_name"], old["members"], None, ())
                    self.credentials.delete_group(
                        tenant, group_id, audit=audit, reconciliation_actions=actions,
                    )
                    self._dispatch_reconciliation(context)
                    return SCIMUserAPI._response(start_response, 204, {})
                if method == "PATCH":
                    body = SCIMUserAPI._body(environ)
                    if body.get("schemas") != ["urn:ietf:params:scim:api:messages:2.0:PatchOp"] or set(body) != {"schemas", "Operations"}:
                        raise SCIMError(400, "invalidSyntax", "SCIM PatchOp schema and Operations are required")
                    operations = body.get("Operations")
                    if not isinstance(operations, list) or not 1 <= len(operations) <= 20:
                        raise SCIMError(400, "invalidSyntax", "Between one and twenty SCIM operations are required")
                    display_name = old["display_name"]
                    member_ids = [member["resource_id"] for member in old["members"]]
                    for operation in operations:
                        if not isinstance(operation, dict) or set(operation) not in ({"op", "path", "value"}, {"op", "path"}):
                            raise SCIMError(400, "invalidSyntax", "Each operation requires op and path, with value except for remove")
                        op_name, path_value = operation["op"], operation["path"]
                        if not isinstance(op_name, str) or not isinstance(path_value, str):
                            raise SCIMError(400, "invalidSyntax", "Operation name and path must be strings")
                        op_name, path_value = op_name.lower(), path_value
                        if op_name not in {"add", "replace", "remove"}:
                            raise SCIMError(400, "invalidSyntax", "Unsupported SCIM operation")
                        if path_value.lower() == "displayname":
                            if op_name == "remove":
                                raise SCIMError(400, "mutability", "Group displayName is required")
                            value = operation.get("value")
                            if not _valid_display_name(value):
                                raise SCIMError(400, "invalidValue", "Group displayName is invalid")
                            display_name = value
                            continue
                        if path_value.lower() == "members":
                            value = operation.get("value")
                            if op_name == "remove":
                                raise SCIMError(400, "invalidPath", "Removing members requires a value-filter path")
                            if not isinstance(value, list) or len(value) > 500:
                                raise SCIMError(400, "invalidValue", "members must be a bounded array")
                            values = []
                            for member in value:
                                if not isinstance(member, dict) or set(member) != {"value"} or not isinstance(member["value"], str):
                                    raise SCIMError(400, "invalidValue", "Each member must contain only a user resource value")
                                values.append(member["value"])
                            if op_name == "replace":
                                member_ids = values
                            else:
                                member_ids.extend(item for item in values if item not in member_ids)
                            if len(member_ids) > 500:
                                raise SCIMError(400, "tooLarge", "Group membership exceeds 500 members")
                            continue
                        match = re.fullmatch(r'members\[value eq "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"\]', path_value, re.IGNORECASE)
                        if match and op_name == "remove" and "value" not in operation:
                            target = match.group(1)
                            member_ids = [item for item in member_ids if item != target]
                            continue
                        raise SCIMError(400, "invalidPath", "Only displayName and bounded members operations are supported")
                    if len(set(member_ids)) != len(member_ids):
                        raise SCIMError(400, "uniqueness", "Duplicate group member")
                    target_members = [{"user_name": self.credentials.get_user(tenant, user_id)["user_name"]} for user_id in member_ids]
                    actions = self._mapping_actions(old["display_name"], old["members"], display_name, target_members)
                    self.credentials.update_group(
                        tenant, group_id, display_name, member_ids,
                        audit={**audit, "operation": "patch"}, reconciliation_actions=actions,
                    )
                    new = self.credentials.get_group(tenant, group_id)
                    self._dispatch_reconciliation(context)
                    return SCIMUserAPI._response(start_response, 200, self._resource(new))
                if method == "PUT":
                    body = SCIMUserAPI._body(environ)
                    if body.get("schemas") != ["urn:ietf:params:scim:schemas:core:2.0:Group"] or set(body) - {"schemas", "externalId", "displayName", "members"}:
                        raise SCIMError(400, "invalidSyntax", "Invalid SCIM Group resource")
                    if body.get("externalId") != old["external_id"]:
                        raise SCIMError(400, "mutability", "Group externalId is immutable")
                    display_name = body.get("displayName")
                    if not _valid_display_name(display_name):
                        raise SCIMError(400, "invalidValue", "Group displayName is invalid")
                    members = body.get("members", [])
                    if not isinstance(members, list) or len(members) > 500:
                        raise SCIMError(400, "tooLarge", "Group membership is invalid")
                    ids = [m.get("value") for m in members if isinstance(m, dict) and set(m) == {"value"} and isinstance(m.get("value"), str)]
                    if len(ids) != len(members) or len(set(ids)) != len(ids):
                        raise SCIMError(400, "invalidValue", "Invalid or duplicate group members")
                    target_members = [{"user_name": self.credentials.get_user(tenant, user_id)["user_name"]} for user_id in ids]
                    actions = self._mapping_actions(old["display_name"], old["members"], display_name, target_members)
                    self.credentials.update_group(
                        tenant, group_id, display_name, ids,
                        audit={**audit, "operation": "replace"}, reconciliation_actions=actions,
                    )
                    new = self.credentials.get_group(tenant, group_id)
                    self._dispatch_reconciliation(context)
                    return SCIMUserAPI._response(start_response, 200, self._resource(new))
            return SCIMUserAPI._response(start_response, 405, {"detail": "Method not allowed"})
        except SCIMError as exc:
            if "tenant" in locals() and "audit" in locals() and audit_operation in {"create", "replace", "patch", "delete"}:
                try:
                    self.credentials.record_failed_mutation(tenant, credential_id, resource_type, resource_id, audit_operation, correlation_id, exc.status)
                except Exception:
                    _LOG.error("SCIM Group failure audit write failed")
                    exc = SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable")
            return SCIMUserAPI._error(start_response, exc)
        except (ValueError, TypeError):
            error = SCIMError(400, "invalidValue", "Invalid SCIM request")
            if "tenant" in locals() and "audit" in locals():
                try:
                    self.credentials.record_failed_mutation(tenant, credential_id, resource_type, resource_id, audit_operation, correlation_id, 400)
                except Exception:
                    _LOG.error("SCIM Group failure audit write failed")
                    error = SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable")
            return SCIMUserAPI._error(start_response, error)
        except IdentityAuthorizationError:
            error = SCIMError(403, "forbidden", "SCIM group mapping is not authorized")
            if "tenant" in locals() and "audit" in locals():
                try:
                    self.credentials.record_failed_mutation(tenant, credential_id, resource_type, resource_id, audit_operation, correlation_id, 403)
                except Exception:
                    _LOG.error("SCIM Group failure audit write failed")
                    error = SCIMError(503, "temporarilyUnavailable", "SCIM service unavailable")
            return SCIMUserAPI._error(start_response, error)
        except Exception:
            if "tenant" in locals() and "audit" in locals():
                try:
                    self.credentials.record_failed_mutation(tenant, credential_id, resource_type, resource_id, audit_operation, correlation_id, 500)
                except Exception:
                    _LOG.error("SCIM Group failure audit write failed")
            _LOG.exception("SCIM Group request failed")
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
        if path == self.base_path + "/ResourceTypes" or path.startswith(self.base_path + "/ResourceTypes/"):
            resources = [
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                 "id": "User", "name": "User", "endpoint": "/Users",
                 "schema": self._SCHEMA_BASE + "User"},
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                 "id": "Group", "name": "Group", "endpoint": "/Groups",
                 "schema": self._SCHEMA_BASE + "Group"},
            ]
            if path != self.base_path + "/ResourceTypes":
                resource_id = path.rsplit("/", 1)[-1]
                match = next((item for item in resources if item["id"] == resource_id), None)
                if match is None:
                    return SCIMUserAPI._response(start_response, 404, {"detail": "Not found"})
                return SCIMUserAPI._response(start_response, 200, match)
            return SCIMUserAPI._response(start_response, 200, {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                "totalResults": len(resources), "Resources": resources,
            })
        if path == self.base_path + "/Schemas" or path.startswith(self.base_path + "/Schemas/"):
            schemas = [
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                 "id": self._SCHEMA_BASE + "User", "name": "User",
                 "attributes": [
                     {"name": "externalId", "type": "string", "multiValued": False, "required": True, "mutability": "readWrite"},
                     {"name": "userName", "type": "string", "multiValued": False, "required": True, "mutability": "readWrite"},
                     {"name": "displayName", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                     {"name": "name", "type": "complex", "multiValued": False, "required": False, "mutability": "readWrite",
                      "subAttributes": [
                          {"name": "formatted", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                          {"name": "familyName", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                          {"name": "givenName", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                          {"name": "middleName", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                          {"name": "honorificPrefix", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                          {"name": "honorificSuffix", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"}
                      ]},
                     {"name": "emails", "type": "complex", "multiValued": True, "required": False, "mutability": "readWrite",
                      "subAttributes": [
                          {"name": "value", "type": "string", "multiValued": False, "required": True, "mutability": "readWrite"},
                          {"name": "type", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"},
                          {"name": "primary", "type": "boolean", "multiValued": False, "required": False, "mutability": "readWrite"},
                          {"name": "display", "type": "string", "multiValued": False, "required": False, "mutability": "readWrite"}
                      ]},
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
            if path != self.base_path + "/Schemas":
                schema_id = path[len(self.base_path + "/Schemas/"):]
                match = next((item for item in schemas if item["id"] == schema_id), None)
                if match is None:
                    return SCIMUserAPI._response(start_response, 404, {"detail": "Not found"})
                return SCIMUserAPI._response(start_response, 200, match)
            return SCIMUserAPI._response(start_response, 200, {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                "totalResults": len(schemas), "Resources": schemas,
            })
        return SCIMUserAPI._response(start_response, 404, {"detail": "Not found"})
