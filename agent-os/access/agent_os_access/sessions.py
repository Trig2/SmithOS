"""Opaque server-side human sessions for SmithOS relying parties.

The caller is responsible for HTTPS and secure cookie transport. Raw session
and CSRF secrets are returned only at creation/rotation and are never stored.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
import secrets
import stat
import sqlite3
import time
from pathlib import Path
from typing import Callable


class SessionError(Exception):
    """Generic session authentication or lifecycle failure."""


@dataclass(frozen=True)
class SessionCredentials:
    session_token: str
    csrf_token: str
    expires_at: int


@dataclass(frozen=True)
class Session:
    session_id: str
    principal_id: str
    tenant_id: str
    issuer: str
    subject: str
    authenticated_at: int
    created_at: int
    expires_at: int


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


class SessionService:
    """SQLite-backed opaque sessions; database access is server-side only."""

    def __init__(
        self,
        database: str | Path,
        *,
        ttl_seconds: int = 8 * 60 * 60,
        clock: Callable[[], float] = time.time,
    ):
        if not 300 <= ttl_seconds <= 7 * 24 * 60 * 60:
            raise ValueError("session TTL must be between 5 minutes and 7 days")
        self.database = str(database)
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        db_path = Path(self.database)
        db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent_stat = db_path.parent.stat()
        if parent_stat.st_uid != os.geteuid() or parent_stat.st_mode & 0o077:
            raise SessionError("session_directory_must_be_private_and_owned")
        if db_path.is_symlink():
            raise SessionError("session_database_must_not_be_symlink")
        existed = db_path.exists()
        if existed:
            file_stat = db_path.stat()
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_uid != os.geteuid() or file_stat.st_mode & 0o077:
                raise SessionError("session_database_must_be_private_and_owned")
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS human_sessions (
                    token_hash TEXT PRIMARY KEY,
                    csrf_hash TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    authenticated_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_human_sessions_principal ON human_sessions(principal_id, tenant_id)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_human_sessions_expiry ON human_sessions(expires_at)")
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=5.0, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def create(self, identity) -> SessionCredentials:
        for field in ("principal_id", "tenant_id", "issuer", "subject", "authenticated_at"):
            if not hasattr(identity, field):
                raise SessionError("invalid_authenticated_identity")
        if not all(isinstance(getattr(identity, field), str) and getattr(identity, field)
                   for field in ("principal_id", "tenant_id", "issuer", "subject")):
            raise SessionError("invalid_authenticated_identity")
        now = int(self.clock())
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self._connect() as db:
            db.execute(
                """INSERT INTO human_sessions
                (token_hash, csrf_hash, principal_id, tenant_id, issuer, subject,
                 authenticated_at, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (_digest(token), _digest(csrf), identity.principal_id,
                 identity.tenant_id, identity.issuer, identity.subject,
                 int(identity.authenticated_at), now, now + self.ttl_seconds),
            )
            db.execute("DELETE FROM human_sessions WHERE expires_at <= ? OR revoked_at IS NOT NULL", (now,))
        return SessionCredentials(token, csrf, now + self.ttl_seconds)

    def authenticate(self, token: str) -> Session:
        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            raise SessionError("invalid_session")
        now = int(self.clock())
        with self._connect() as db:
            row = db.execute(
                """SELECT * FROM human_sessions
                WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?""",
                (_digest(token), now),
            ).fetchone()
        if row is None:
            raise SessionError("invalid_session")
        return Session(
            session_id=row["token_hash"][:16],
            principal_id=row["principal_id"],
            tenant_id=row["tenant_id"],
            issuer=row["issuer"],
            subject=row["subject"],
            authenticated_at=row["authenticated_at"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
        )

    def verify_csrf(self, token: str, csrf_token: str) -> Session:
        session = self.authenticate(token)
        if not isinstance(csrf_token, str) or not 32 <= len(csrf_token) <= 128:
            raise SessionError("csrf_validation_failed")
        with self._connect() as db:
            row = db.execute(
                "SELECT csrf_hash FROM human_sessions WHERE token_hash = ? AND revoked_at IS NULL",
                (_digest(token),),
            ).fetchone()
        if row is None or not hmac.compare_digest(row["csrf_hash"], _digest(csrf_token)):
            raise SessionError("csrf_validation_failed")
        return session

    def revoke(self, token: str, *, csrf_token: str) -> None:
        self.verify_csrf(token, csrf_token)
        now = int(self.clock())
        with self._connect() as db:
            db.execute(
                "UPDATE human_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, _digest(token)),
            )

    def revoke_principal(self, *, tenant_id: str, principal_id: str) -> int:
        """Revoke every active session for one tenant-qualified principal.

        This is a trusted server-side administrative operation. It accepts no
        browser token and must only be called after an administrator-authorized
        identity lifecycle decision.
        """
        if (not isinstance(tenant_id, str) or not tenant_id
                or not isinstance(principal_id, str) or not principal_id):
            raise SessionError("invalid_principal_scope")
        now = int(self.clock())
        with self._connect() as db:
            changed = db.execute(
                """UPDATE human_sessions SET revoked_at = ?
                WHERE tenant_id = ? AND principal_id = ? AND revoked_at IS NULL
                  AND expires_at > ?""",
                (now, tenant_id, principal_id, now),
            ).rowcount
        return changed

    def rotate(self, token: str, *, csrf_token: str) -> SessionCredentials:
        session = self.verify_csrf(token, csrf_token)
        now = int(self.clock())
        new_token = secrets.token_urlsafe(32)
        new_csrf = secrets.token_urlsafe(32)
        with self._connect() as db:
            row = db.execute(
                """SELECT * FROM human_sessions
                WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?""",
                (_digest(token), now),
            ).fetchone()
            if row is None:
                raise SessionError("invalid_session")
            changed = db.execute(
                "UPDATE human_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, _digest(token)),
            ).rowcount
            if changed != 1:
                raise SessionError("invalid_session")
            db.execute(
                """INSERT INTO human_sessions
                (token_hash, csrf_hash, principal_id, tenant_id, issuer, subject,
                 authenticated_at, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (_digest(new_token), _digest(new_csrf), session.principal_id,
                 session.tenant_id, session.issuer, session.subject,
                 session.authenticated_at, now, now + self.ttl_seconds),
            )
        return SessionCredentials(new_token, new_csrf, now + self.ttl_seconds)
