"""Persistent, fingerprint-addressed device CA issuer trust lifecycle.

This module manages public issuer certificates and lifecycle metadata only.
It never loads or stores CA private keys and never automatically selects a
replacement issuer after compromise.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from .certificates import CertificateDenied, CertificateInvalid, DeviceCertificateAuthority


def issuer_fingerprint(certificate: x509.Certificate) -> str:
    if not isinstance(certificate, x509.Certificate):
        raise CertificateInvalid("issuer_certificate_invalid")
    return certificate.fingerprint(hashes.SHA256()).hex()


def _stamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise CertificateInvalid("timezone_aware_clock_required")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class IssuerTrustStore:
    """SQLite-backed trust registry for independent self-signed SmithOS roots."""

    def __init__(self, database: str | Path, *,
                 initial_issuer: x509.Certificate | None = None,
                 clock=lambda: datetime.now(timezone.utc)):
        self.database = str(database)
        self.clock = clock
        if initial_issuer is not None:
            DeviceCertificateAuthority._validate_root(initial_issuer, now=clock())
        target = Path(self.database)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = target.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise CertificateInvalid("issuer_state_directory_must_be_private")
        if target.is_symlink():
            raise CertificateInvalid("issuer_database_must_not_be_symlink")
        if target.exists():
            info = target.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise CertificateInvalid("issuer_database_must_be_private")
        existed = target.exists()
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS ca_issuers (
                    fingerprint TEXT PRIMARY KEY CHECK(length(fingerprint)=64),
                    certificate_pem TEXT NOT NULL,
                    subject_rfc4514 TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN
                        ('staged','active','retiring','retired','compromised')),
                    staged_at TEXT NOT NULL,
                    activated_at TEXT,
                    retired_at TEXT,
                    compromised_at TEXT,
                    updated_at TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_ca_issuers_single_active
                ON ca_issuers(state) WHERE state='active'
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS ca_issuer_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    issuer_fingerprint TEXT NOT NULL,
                    old_state TEXT,
                    new_state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TRIGGER IF NOT EXISTS ca_issuer_events_no_update
                BEFORE UPDATE ON ca_issuer_events
                BEGIN SELECT RAISE(ABORT, 'issuer_events_are_immutable'); END
            """)
            db.execute("""
                CREATE TRIGGER IF NOT EXISTS ca_issuer_events_no_delete
                BEFORE DELETE ON ca_issuer_events
                BEGIN SELECT RAISE(ABORT, 'issuer_events_are_immutable'); END
            """)
            if initial_issuer is not None:
                fingerprint = issuer_fingerprint(initial_issuer)
                existing = db.execute(
                    "SELECT certificate_pem FROM ca_issuers WHERE fingerprint=?",
                    (fingerprint,),
                ).fetchone()
                if existing is None:
                    # Migrate only the explicitly configured legacy root. Never
                    # infer additional trust from certificates or filesystem state.
                    now = _stamp(clock())
                    pem = initial_issuer.public_bytes(serialization.Encoding.PEM).decode("ascii")
                    active = db.execute(
                        "SELECT fingerprint FROM ca_issuers WHERE state='active'"
                    ).fetchone()
                    if active is not None:
                        raise CertificateInvalid("issuer_trust_store_already_initialized")
                    db.execute(
                        "INSERT INTO ca_issuers VALUES (?,?,?,?,?,?,?,?,?)",
                        (fingerprint, pem, initial_issuer.subject.rfc4514_string(),
                         "active", now, now, None, None, now),
                    )
                    self._event(db, fingerprint, None, "active",
                                "legacy-single-root-migration",
                                "migrate configured legacy issuer", now)
                else:
                    parsed = x509.load_pem_x509_certificate(existing["certificate_pem"].encode("ascii"))
                    if issuer_fingerprint(parsed) != fingerprint:
                        raise CertificateInvalid("issuer_fingerprint_collision")
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @staticmethod
    def _event(db, fingerprint, old_state, new_state, actor, reason, now):
        db.execute(
            "INSERT INTO ca_issuer_events "
            "(event_id,issuer_fingerprint,old_state,new_state,actor,reason,occurred_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), fingerprint, old_state, new_state, actor, reason, now),
        )

    @staticmethod
    def _validate_audit(actor: str, reason: str) -> None:
        if (not isinstance(actor, str) or not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,128}", actor)
                or not isinstance(reason, str) or not reason.strip() or len(reason) > 512):
            raise CertificateInvalid("issuer_audit_metadata_invalid")

    @staticmethod
    def _validate_fingerprint(fingerprint: str) -> None:
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise CertificateInvalid("invalid_issuer_fingerprint")

    def stage(self, certificate: x509.Certificate, *, actor: str, reason: str) -> str:
        self._validate_audit(actor, reason)
        DeviceCertificateAuthority._validate_root(certificate, now=self.clock())
        fingerprint = issuer_fingerprint(certificate)
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        now = _stamp(self.clock())
        with self._connect() as db:
            if db.execute("SELECT 1 FROM ca_issuers WHERE fingerprint=?",
                          (fingerprint,)).fetchone():
                raise CertificateDenied("issuer_already_registered")
            db.execute(
                "INSERT INTO ca_issuers VALUES (?,?,?,?,?,?,?,?,?)",
                (fingerprint, pem, certificate.subject.rfc4514_string(),
                 "staged", now, None, None, None, now),
            )
            self._event(db, fingerprint, None, "staged", actor, reason, now)
        return fingerprint

    def activate(self, fingerprint: str, *, actor: str, reason: str) -> None:
        self._validate_audit(actor, reason)
        self._validate_fingerprint(fingerprint)
        now = _stamp(self.clock())
        with self._connect() as db:
            target = db.execute(
                "SELECT state,certificate_pem FROM ca_issuers WHERE fingerprint=?",
                (fingerprint,),
            ).fetchone()
            if not target or target["state"] != "staged":
                raise CertificateDenied("issuer_not_staged")
            certificate = x509.load_pem_x509_certificate(target["certificate_pem"].encode("ascii"))
            DeviceCertificateAuthority._validate_root(certificate, now=self.clock())
            current = db.execute(
                "SELECT fingerprint FROM ca_issuers WHERE state='active'"
            ).fetchone()
            if current:
                old_fp = current["fingerprint"]
                db.execute(
                    "UPDATE ca_issuers SET state='retiring',updated_at=? "
                    "WHERE fingerprint=? AND state='active'", (now, old_fp),
                )
                self._event(db, old_fp, "active", "retiring", actor,
                            "superseded by " + fingerprint + ": " + reason, now)
            db.execute(
                "UPDATE ca_issuers SET state='active',activated_at=?,updated_at=? "
                "WHERE fingerprint=? AND state='staged'", (now, now, fingerprint),
            )
            self._event(db, fingerprint, "staged", "active", actor, reason, now)

    def retire(self, fingerprint: str, *, actor: str, reason: str) -> None:
        self._transition(fingerprint, {"retiring"}, "retired", actor, reason, "retired_at")

    def compromise(self, fingerprint: str, *, actor: str, reason: str) -> None:
        self._transition(fingerprint, {"staged", "active", "retiring"},
                         "compromised", actor, reason, "compromised_at")

    def _transition(self, fingerprint, expected, target, actor, reason, timestamp_field):
        self._validate_audit(actor, reason)
        self._validate_fingerprint(fingerprint)
        now = _stamp(self.clock())
        with self._connect() as db:
            row = db.execute("SELECT state FROM ca_issuers WHERE fingerprint=?",
                             (fingerprint,)).fetchone()
            if not row or row["state"] not in expected:
                raise CertificateDenied("issuer_transition_not_permitted")
            db.execute(
                f"UPDATE ca_issuers SET state=?,{timestamp_field}=?,updated_at=? "
                "WHERE fingerprint=?", (target, now, now, fingerprint),
            )
            self._event(db, fingerprint, row["state"], target, actor, reason, now)

    def get(self, fingerprint: str) -> dict | None:
        self._validate_fingerprint(fingerprint)
        with self._connect() as db:
            row = db.execute(
                "SELECT fingerprint,certificate_pem,subject_rfc4514,state,staged_at,"
                "activated_at,retired_at,compromised_at,updated_at "
                "FROM ca_issuers WHERE fingerprint=?", (fingerprint,),
            ).fetchone()
        return dict(row) if row else None

    def trusted_issuers(self) -> list[dict]:
        """Return public issuer records accepted for leaf authentication."""
        with self._connect() as db:
            rows = db.execute(
                "SELECT fingerprint,certificate_pem,subject_rfc4514,state,staged_at,"
                "activated_at,retired_at,compromised_at,updated_at "
                "FROM ca_issuers WHERE state IN ('active','retiring') ORDER BY fingerprint"
            ).fetchall()
        return [dict(row) for row in rows]

    def active_issuer(self) -> dict:
        with self._connect() as db:
            row = db.execute(
                "SELECT fingerprint,certificate_pem,subject_rfc4514,state,staged_at,"
                "activated_at,retired_at,compromised_at,updated_at "
                "FROM ca_issuers WHERE state='active'"
            ).fetchone()
        if not row:
            raise CertificateDenied("active_issuer_not_configured")
        return dict(row)

    def events(self, *, after_sequence: int = 0, limit: int = 100) -> list[dict]:
        if (not isinstance(after_sequence, int) or isinstance(after_sequence, bool)
                or after_sequence < 0):
            raise CertificateInvalid("invalid_issuer_event_cursor")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise CertificateInvalid("invalid_issuer_event_page_size")
        with self._connect() as db:
            rows = db.execute(
                "SELECT sequence,event_id,issuer_fingerprint,old_state,new_state,actor,reason,occurred_at "
                "FROM ca_issuer_events WHERE sequence>? ORDER BY sequence LIMIT ?",
                (after_sequence, limit),
            ).fetchall()
        return [dict(row) for row in rows]
