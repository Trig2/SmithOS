"""Durable state for authenticated issuer-bundle rollouts.

This module does not perform network distribution or authenticate callers.
Callers MUST derive gateway_identity from the independently verified mTLS
client certificate, never from request JSON or an untrusted proxy header.
"""
from __future__ import annotations
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
import stat
import uuid


class IssuerBundleRolloutError(Exception):
    """Safe rollout state error."""


def _timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise IssuerBundleRolloutError("timezone_aware_clock_required")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class IssuerBundleRolloutStore:
    """SQLite rollout ledger; transport and gateway authentication are external."""

    def __init__(self, database: str | Path, *, clock=lambda: datetime.now(timezone.utc)):
        self.database = Path(database)
        self.clock = clock
        self.database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = self.database.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise IssuerBundleRolloutError("rollout_directory_must_be_private")
        if self.database.is_symlink():
            raise IssuerBundleRolloutError("rollout_database_must_not_be_symlink")
        if self.database.exists():
            info = self.database.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise IssuerBundleRolloutError("rollout_database_must_be_private")
        existed = self.database.exists()
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS issuer_bundle_rollouts (
                rollout_id TEXT PRIMARY KEY, bundle_sha256 TEXT NOT NULL CHECK(length(bundle_sha256)=64),
                created_at TEXT NOT NULL, created_by TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS issuer_bundle_targets (
                rollout_id TEXT NOT NULL REFERENCES issuer_bundle_rollouts(rollout_id),
                gateway_identity TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','installed','reloaded','failed')),
                observed_sha256 TEXT, reported_at TEXT, error_code TEXT,
                PRIMARY KEY (rollout_id,gateway_identity))""")
            db.execute("""CREATE TABLE IF NOT EXISTS issuer_bundle_rollout_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
                rollout_id TEXT NOT NULL, gateway_identity TEXT, old_state TEXT,
                new_state TEXT NOT NULL, observed_sha256 TEXT, actor TEXT NOT NULL,
                occurred_at TEXT NOT NULL)""")
            db.execute("""CREATE TRIGGER IF NOT EXISTS issuer_bundle_events_no_update
                BEFORE UPDATE ON issuer_bundle_rollout_events
                BEGIN SELECT RAISE(ABORT, 'rollout_events_are_immutable'); END""")
            db.execute("""CREATE TRIGGER IF NOT EXISTS issuer_bundle_events_no_delete
                BEFORE DELETE ON issuer_bundle_rollout_events
                BEGIN SELECT RAISE(ABORT, 'rollout_events_are_immutable'); END""")
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @staticmethod
    def _valid(value, pattern, error):
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise IssuerBundleRolloutError(error)
        return value

    @classmethod
    def _identity(cls, value):
        return cls._valid(value, r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}", "gateway_identity_invalid")

    @classmethod
    def _actor(cls, value):
        return cls._valid(value, r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}", "rollout_actor_invalid")

    @classmethod
    def _digest(cls, value):
        return cls._valid(value, r"[0-9a-f]{64}", "bundle_digest_invalid")

    @staticmethod
    def _event(db, rollout_id, gateway, old, new, digest, actor, timestamp):
        db.execute("""INSERT INTO issuer_bundle_rollout_events
            (event_id,rollout_id,gateway_identity,old_state,new_state,observed_sha256,actor,occurred_at)
            VALUES (?,?,?,?,?,?,?,?)""",
            (str(uuid.uuid4()), rollout_id, gateway, old, new, digest, actor, timestamp))

    def create(self, bundle_sha256, gateways, *, actor):
        digest, actor = self._digest(bundle_sha256), self._actor(actor)
        if not isinstance(gateways, list) or not gateways:
            raise IssuerBundleRolloutError("rollout_targets_required")
        targets = [self._identity(item) for item in gateways]
        if len(set(targets)) != len(targets):
            raise IssuerBundleRolloutError("duplicate_rollout_target")
        rollout_id, now = str(uuid.uuid4()), _timestamp(self.clock())
        with self._connect() as db:
            db.execute("INSERT INTO issuer_bundle_rollouts VALUES (?,?,?,?)",
                       (rollout_id, digest, now, actor))
            db.executemany("""INSERT INTO issuer_bundle_targets
                (rollout_id,gateway_identity,state) VALUES (?,?, 'pending')""",
                [(rollout_id, gateway) for gateway in sorted(targets)])
            self._event(db, rollout_id, None, None, "created", digest, actor, now)
            for gateway in sorted(targets):
                self._event(db, rollout_id, gateway, None, "pending", None, actor, now)
        return rollout_id

    def report(self, rollout_id, *, gateway_identity, observed_sha256, nginx_reloaded, error_code=None):
        """Record a report only after caller authenticates gateway_identity via mTLS."""
        try:
            rollout_id = str(uuid.UUID(rollout_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise IssuerBundleRolloutError("rollout_id_invalid") from exc
        gateway = self._identity(gateway_identity)
        if not isinstance(nginx_reloaded, bool):
            raise IssuerBundleRolloutError("reload_result_invalid")
        digest = None if observed_sha256 is None else self._digest(observed_sha256)
        if error_code is not None:
            error_code = self._valid(error_code, r"[a-z][a-z0-9_]{0,63}", "rollout_error_code_invalid")
        now = _timestamp(self.clock())
        with self._connect() as db:
            row = db.execute("""SELECT t.state,r.bundle_sha256 FROM issuer_bundle_targets t
                JOIN issuer_bundle_rollouts r USING (rollout_id)
                WHERE t.rollout_id=? AND t.gateway_identity=?""", (rollout_id, gateway)).fetchone()
            if row is None:
                raise IssuerBundleRolloutError("gateway_not_in_rollout")
            old, expected = row["state"], row["bundle_sha256"]
            if old in {"failed", "reloaded"}:
                if old == "reloaded" and digest == expected and nginx_reloaded and error_code is None:
                    return self.get_target(rollout_id, gateway)
                raise IssuerBundleRolloutError("rollout_target_terminal")
            if error_code is not None or digest != expected:
                new, safe_error = "failed", error_code or "bundle_digest_mismatch"
            elif nginx_reloaded:
                new, safe_error = "reloaded", None
            else:
                new, safe_error = "installed", None
            if old == "installed" and new == "installed":
                return self.get_target(rollout_id, gateway)
            db.execute("""UPDATE issuer_bundle_targets SET state=?,observed_sha256=?,
                reported_at=?,error_code=? WHERE rollout_id=? AND gateway_identity=?""",
                (new, digest, now, safe_error, rollout_id, gateway))
            self._event(db, rollout_id, gateway, old, new, digest, "gateway:" + gateway, now)
        return self.get_target(rollout_id, gateway)

    def list_pending_targets(self, gateway_identity, *, limit=20):
        """Return bounded active rollout assignments for one authenticated gateway."""
        gateway = self._identity(gateway_identity)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise IssuerBundleRolloutError("rollout_query_limit_invalid")
        with self._connect() as db:
            rows = db.execute("""SELECT r.rollout_id,r.bundle_sha256,t.state
                FROM issuer_bundle_targets t JOIN issuer_bundle_rollouts r USING (rollout_id)
                WHERE t.gateway_identity=? AND t.state IN ('pending','installed')
                ORDER BY r.created_at,r.rollout_id LIMIT ?""", (gateway, limit)).fetchall()
        return [dict(row) for row in rows]

    def get_target(self, rollout_id, gateway_identity):
        gateway = self._identity(gateway_identity)
        try:
            rollout_id = str(uuid.UUID(rollout_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise IssuerBundleRolloutError("rollout_id_invalid") from exc
        with self._connect() as db:
            row = db.execute("""SELECT r.bundle_sha256,t.gateway_identity,t.state,
                t.observed_sha256,t.reported_at,t.error_code FROM issuer_bundle_targets t
                JOIN issuer_bundle_rollouts r USING (rollout_id)
                WHERE t.rollout_id=? AND t.gateway_identity=?""", (rollout_id, gateway)).fetchone()
        if row is None:
            raise IssuerBundleRolloutError("gateway_not_in_rollout")
        return dict(row)

    def get_rollout(self, rollout_id):
        try:
            rollout_id = str(uuid.UUID(rollout_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise IssuerBundleRolloutError("rollout_id_invalid") from exc
        with self._connect() as db:
            rollout = db.execute("SELECT * FROM issuer_bundle_rollouts WHERE rollout_id=?",
                                 (rollout_id,)).fetchone()
            if rollout is None:
                raise IssuerBundleRolloutError("rollout_not_found")
            targets = db.execute("""SELECT gateway_identity,state,observed_sha256,reported_at,error_code
                FROM issuer_bundle_targets WHERE rollout_id=? ORDER BY gateway_identity""",
                (rollout_id,)).fetchall()
        states = [row["state"] for row in targets]
        return {**dict(rollout), "targets": [dict(row) for row in targets],
            "summary": {"total": len(states), "pending": states.count("pending"),
                "installed": states.count("installed"), "reloaded": states.count("reloaded"),
                "failed": states.count("failed"),
                "converged": bool(states) and all(state == "reloaded" for state in states)}}
