"""Tenant-isolated device enrollment and inventory registry reference service.

This is an in-process reference service. Production adapters must authenticate
administrators and device certificates before constructing trusted contexts.
No certificate authority or hardware attestation is implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import uuid
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.x509.oid import NameOID


PLATFORMS = {"smithos-linux", "windows", "macos", "android"}
LIFECYCLE = {"pending", "active", "suspended", "revoked"}
_GRANT_RE = re.compile(r"^sos_enroll_[A-Za-z0-9_-]{32,128}$")


class FleetError(Exception):
    """Base class for safe, deterministic fleet service errors."""


class FleetDenied(FleetError):
    """Authentication, authorization, or lifecycle denial."""


class FleetInvalid(FleetError):
    """Malformed or unsupported request."""


@dataclass(frozen=True)
class FleetAdminContext:
    principal_id: str
    tenant_id: str
    authenticated: bool
    can_manage_devices: bool


@dataclass(frozen=True)
class DeviceAuthContext:
    """Must be created only after a trusted adapter verifies the client certificate."""
    device_id: str
    tenant_id: str
    key_thumbprint: str
    certificate_valid: bool


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise FleetInvalid("timezone_aware_timestamp_required")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_stamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise FleetInvalid("invalid_stored_timestamp")
    return parsed.astimezone(timezone.utc)


def _private_database(path: str | Path) -> str:
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = target.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise FleetInvalid("fleet_state_directory_must_be_private")
    if target.is_symlink():
        raise FleetInvalid("fleet_database_must_not_be_symlink")
    existed = target.exists()
    if existed:
        info = target.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise FleetInvalid("fleet_database_must_be_private")
    return str(target)


def _public_key(csr_pem: str):
    if not isinstance(csr_pem, str) or not 64 <= len(csr_pem) <= 16384:
        raise FleetInvalid("invalid_device_csr")
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        if not csr.is_signature_valid:
            raise FleetInvalid("invalid_csr_signature")
        key = csr.public_key()
        if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
            raise FleetInvalid("device_rsa_key_too_small")
        if not isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey,
                                ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            raise FleetInvalid("unsupported_device_key_type")
        der = key.public_bytes(serialization.Encoding.DER,
                               serialization.PublicFormat.SubjectPublicKeyInfo)
        return key, hashlib.sha256(der).hexdigest()
    except (ValueError, TypeError, UnicodeError) as exc:
        if isinstance(exc, FleetInvalid):
            raise
        raise FleetInvalid("invalid_device_csr") from exc


def _verify(key, signature: bytes, message: bytes) -> None:
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, message, padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
            ), hashes.SHA256())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(signature, message)
    except Exception as exc:
        raise FleetDenied("device_proof_invalid") from exc


class DeviceFleetService:
    """SQLite-backed enrollment, lifecycle, and inventory reference service.

    Enrollment proof is verified against the CSR public key. Device certificate
    issuance is intentionally delegated to a separately reviewed CA integration.
    """

    def __init__(self, database: str | Path, *, clock: Callable[[], datetime] = _now,
                 grant_ttl: timedelta = timedelta(minutes=15),
                 challenge_ttl: timedelta = timedelta(minutes=5),
                 certificate_database: str | Path | None = None):
        if not timedelta(seconds=30) <= grant_ttl <= timedelta(hours=24):
            raise ValueError("grant_ttl must be between 30 seconds and 24 hours")
        if not timedelta(seconds=15) <= challenge_ttl <= timedelta(minutes=10):
            raise ValueError("challenge_ttl must be between 15 seconds and 10 minutes")
        self.database = _private_database(database)
        self.certificate_database = (str(Path(certificate_database)) if certificate_database is not None else str(Path(self.database).with_name("certificates.sqlite3")))
        self.clock = clock
        self.grant_ttl = grant_ttl
        self.challenge_ttl = challenge_ttl
        existed = Path(self.database).exists()
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS enrollment_grants (
                    token_digest TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                    platform TEXT NOT NULL, expires_at TEXT NOT NULL,
                    require_approval INTEGER NOT NULL, consumed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS enrollment_challenges (
                    challenge_id TEXT PRIMARY KEY, token_digest TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL, platform TEXT NOT NULL,
                    device_label TEXT NOT NULL, agent_version TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL, key_thumbprint TEXT NOT NULL,
                    challenge_digest TEXT NOT NULL, expires_at TEXT NOT NULL,
                    consumed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS fleet_devices (
                    device_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                    platform TEXT NOT NULL, lifecycle_state TEXT NOT NULL
                      CHECK(lifecycle_state IN ('pending','active','suspended','revoked')),
                    device_label TEXT NOT NULL, agent_version TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL, key_thumbprint TEXT NOT NULL,
                    require_approval INTEGER NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    last_seen_at TEXT, inventory_sequence INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_fleet_tenant_state
                  ON fleet_devices(tenant_id,lifecycle_state);
                CREATE TABLE IF NOT EXISTS fleet_inventory (
                    device_id TEXT NOT NULL REFERENCES fleet_devices(device_id),
                    sequence INTEGER NOT NULL, received_at TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    PRIMARY KEY(device_id,sequence)
                );
                CREATE TABLE IF NOT EXISTS fleet_audit (
                    event_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL, device_id TEXT, event_type TEXT NOT NULL,
                    outcome TEXT NOT NULL, occurred_at TEXT NOT NULL,
                    correlation_id TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fleet_audit_tenant_time
                  ON fleet_audit(tenant_id,occurred_at);
            """)
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def _admin(self, context: FleetAdminContext):
        if (not isinstance(context, FleetAdminContext) or context.authenticated is not True
                or context.can_manage_devices is not True
                or not context.principal_id or not context.tenant_id):
            raise FleetDenied("device_administration_not_authorized")

    def _audit(self, db, tenant, actor, device, event, outcome, correlation):
        db.execute("INSERT INTO fleet_audit VALUES (?,?,?,?,?,?,?,?)",
                   ("fa_" + secrets.token_hex(16), tenant, actor, device, event,
                    outcome, _stamp(self.clock()), correlation))

    def create_enrollment_grant(self, admin: FleetAdminContext, *, platform: str,
                                require_approval: bool = True) -> str:
        self._admin(admin)
        if platform not in PLATFORMS or type(require_approval) is not bool:
            raise FleetInvalid("invalid_enrollment_grant")
        token = "sos_enroll_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self.clock()
        with self._connect() as db:
            db.execute("INSERT INTO enrollment_grants VALUES (?,?,?,?,?,NULL)",
                       (digest, admin.tenant_id, platform,
                        _stamp(now + self.grant_ttl), int(require_approval)))
            self._audit(db, admin.tenant_id, admin.principal_id, None,
                        "device.enrollment_grant_created", "allow", str(uuid.uuid4()))
        return token

    def begin_enrollment(self, token: str, *, platform: str, csr_pem: str,
                         agent_version: str, device_label: str = "Unnamed device") -> dict:
        if not isinstance(token, str) or not _GRANT_RE.fullmatch(token):
            raise FleetDenied("enrollment_grant_invalid")
        if platform not in PLATFORMS:
            raise FleetInvalid("unsupported_device_platform")
        if not isinstance(agent_version, str) or not 1 <= len(agent_version) <= 64:
            raise FleetInvalid("invalid_agent_version")
        if not isinstance(device_label, str) or not 1 <= len(device_label.strip()) <= 128:
            raise FleetInvalid("invalid_device_label")
        key, thumbprint = _public_key(csr_pem)
        public_pem = key.public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self.clock()
        challenge = secrets.token_bytes(32)
        challenge_id = str(uuid.uuid4())
        with self._connect() as db:
            grant = db.execute("SELECT * FROM enrollment_grants WHERE token_digest=?",
                               (digest,)).fetchone()
            if (not grant or grant["consumed_at"] is not None
                    or _parse_stamp(grant["expires_at"]) <= now
                    or grant["platform"] != platform):
                raise FleetDenied("enrollment_grant_invalid")
            existing = db.execute("SELECT 1 FROM enrollment_challenges WHERE token_digest=?", (digest,)).fetchone()
            if existing:
                raise FleetDenied("enrollment_challenge_already_issued")
            db.execute("""INSERT INTO enrollment_challenges VALUES
                (?,?,?,?,?,?,?,?,?,?,NULL)""",
                (challenge_id, digest, grant["tenant_id"], platform, device_label.strip(),
                 agent_version, public_pem, thumbprint,
                 hashlib.sha256(challenge).hexdigest(),
                 _stamp(now + self.challenge_ttl)))
        return {"schema_version": "1.0", "challenge_id": challenge_id,
                "challenge": base64.urlsafe_b64encode(challenge).rstrip(b"=").decode(),
                "csr_thumbprint": thumbprint,
                "expires_at": _stamp(now + self.challenge_ttl)}

    def complete_enrollment(self, token: str, *, challenge_id: str,
                             signature: str) -> dict:
        if not isinstance(token, str) or not _GRANT_RE.fullmatch(token):
            raise FleetDenied("enrollment_grant_invalid")
        if (not isinstance(challenge_id, str) or not isinstance(signature, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{86,1366}", signature)):
            raise FleetInvalid("invalid_enrollment_proof")
        try:
            challenge_uuid = str(uuid.UUID(challenge_id))
            raw_signature = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        except (ValueError, TypeError) as exc:
            raise FleetInvalid("invalid_enrollment_proof") from exc
        if len(raw_signature) < 64 or len(raw_signature) > 1024:
            raise FleetInvalid("invalid_enrollment_proof")
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self.clock()
        with self._connect() as db:
            row = db.execute("""SELECT c.*,g.consumed_at AS grant_consumed,
                g.expires_at AS grant_expires, g.require_approval AS require_approval FROM enrollment_challenges c
                JOIN enrollment_grants g ON g.token_digest=c.token_digest
                WHERE c.challenge_id=? AND c.token_digest=?""",
                (challenge_uuid, digest)).fetchone()
            if (not row or row["consumed_at"] is not None or row["grant_consumed"] is not None
                    or _parse_stamp(row["expires_at"]) <= now
                    or _parse_stamp(row["grant_expires"]) <= now):
                raise FleetDenied("enrollment_challenge_invalid")
            key = serialization.load_pem_public_key(row["public_key_pem"].encode("ascii"))
            challenge_bytes = None
            # Challenge bytes are stored only as a digest; recoverable challenge
            # is returned to the endpoint, so signature verifies its digest input.
            # The digest itself is the canonical signed challenge message.
            signed_message = ("SmithOS-Device-Enroll-v1:" + challenge_uuid + ":"
                              + row["challenge_digest"] + ":" + row["key_thumbprint"]).encode()
            _verify(key, raw_signature, signed_message)
            device_id = str(uuid.uuid4())
            # Activation is always a separate trusted control-plane transition.
            # This reference service does not issue device certificates.
            consumed = db.execute("UPDATE enrollment_grants SET consumed_at=? WHERE token_digest=? AND consumed_at IS NULL",
                       (_stamp(now), digest))
            if consumed.rowcount != 1:
                raise FleetDenied("enrollment_grant_already_consumed")
            challenge_consumed = db.execute("UPDATE enrollment_challenges SET consumed_at=? WHERE challenge_id=? AND consumed_at IS NULL",
                       (_stamp(now), challenge_uuid))
            if challenge_consumed.rowcount != 1:
                raise FleetDenied("enrollment_challenge_already_consumed")
            db.execute("""INSERT INTO fleet_devices
                (device_id,tenant_id,platform,lifecycle_state,device_label,agent_version,
                 public_key_pem,key_thumbprint,require_approval,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (device_id,row["tenant_id"],row["platform"],"pending",row["device_label"],
                 row["agent_version"],row["public_key_pem"],row["key_thumbprint"],
                 row["require_approval"],_stamp(now),_stamp(now)))
            self._audit(db,row["tenant_id"],"device-enrollment",device_id,
                        "device.enrolled", "allow", challenge_uuid)
        return {"device_id": device_id, "tenant_id": row["tenant_id"],
                "lifecycle_state": "pending", "key_thumbprint": row["key_thumbprint"],
                "certificate_issuance": "not_configured"}

    def _has_active_certificate(self, device_id: str) -> bool:
        certificate_path = Path(self.certificate_database)
        if certificate_path.is_symlink() or not certificate_path.is_file():
            return False
        info = certificate_path.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            return False
        try:
            with sqlite3.connect(f"file:{certificate_path}?mode=ro", uri=True, timeout=2) as db:
                row = db.execute(
                    "SELECT 1 FROM device_certificates WHERE device_id=? AND status='active' AND not_after>? LIMIT 1",
                    (device_id, _stamp(self.clock())),
                ).fetchone()
                return row is not None
        except sqlite3.Error:
            return False

    def transition_device(self, admin: FleetAdminContext, device_id: str,
                          target_state: str) -> None:
        self._admin(admin)
        if target_state not in {"active", "suspended", "revoked"}:
            raise FleetInvalid("invalid_device_transition")
        with self._connect() as db:
            row = db.execute("SELECT * FROM fleet_devices WHERE device_id=? AND tenant_id=?",
                             (device_id, admin.tenant_id)).fetchone()
            if not row:
                raise FleetDenied("device_not_found")
            current = row["lifecycle_state"]
            allowed = {
                "pending": {"active", "revoked"},
                "active": {"suspended", "revoked"},
                "suspended": {"active", "revoked"},
                "revoked": set(),
            }
            if target_state not in allowed[current]:
                raise FleetDenied("device_lifecycle_transition_denied")
            if current == "pending" and target_state == "active" and not self._has_active_certificate(device_id):
                raise FleetDenied("active_device_certificate_required")
            now = _stamp(self.clock())
            db.execute("UPDATE fleet_devices SET lifecycle_state=?,updated_at=? WHERE device_id=?",
                       (target_state, now, device_id))
            self._audit(db,admin.tenant_id,admin.principal_id,device_id,
                        "device."+target_state,"allow",str(uuid.uuid4()))

    def get_device(self, admin: FleetAdminContext, device_id: str) -> dict:
        self._admin(admin)
        with self._connect() as db:
            row = db.execute("SELECT device_id,platform,lifecycle_state,device_label,"
                             "agent_version,key_thumbprint,created_at,updated_at,last_seen_at "
                             "FROM fleet_devices WHERE device_id=? AND tenant_id=?",
                             (device_id,admin.tenant_id)).fetchone()
            if not row:
                raise FleetDenied("device_not_found")
            return dict(row)

    def ingest_inventory(self, device: DeviceAuthContext, snapshot: dict) -> None:
        if (not isinstance(device, DeviceAuthContext) or device.certificate_valid is not True
                or not device.device_id or not device.tenant_id):
            raise FleetDenied("device_authentication_required")
        if not isinstance(snapshot, dict) or set(snapshot) - {
            "schema_version","device_id","sequence","collected_at","agent_version",
            "platform","hardware","software","health"
        }:
            raise FleetInvalid("inventory_schema_invalid")
        required = {"schema_version","device_id","sequence","collected_at","agent_version","platform","hardware","software"}
        if (not required.issubset(snapshot)
                or snapshot.get("schema_version") != "1.0" or snapshot.get("device_id") != device.device_id
                or type(snapshot.get("sequence")) is not int or snapshot["sequence"] < 1
                or snapshot.get("platform") not in PLATFORMS):
            raise FleetInvalid("inventory_schema_invalid")
        _parse_stamp(snapshot.get("collected_at", ""))
        if not isinstance(snapshot.get("agent_version"), str) or len(snapshot["agent_version"]) > 64:
            raise FleetInvalid("inventory_schema_invalid")
        hardware = snapshot.get("hardware")
        software = snapshot.get("software")
        health = snapshot.get("health", {})
        if (not isinstance(hardware, dict) or set(hardware) - {"architecture","logical_cpu_count","memory_bytes","storage_capacity_bytes"}
                or not isinstance(software, dict) or set(software) - {"os_release","os_build","installed_packages"}
                or not isinstance(health, dict) or set(health) - {"agent_status","last_boot_at","reported_capabilities"}):
            raise FleetInvalid("inventory_schema_invalid")
        for field, maximum in (("logical_cpu_count",4096),("memory_bytes",1099511627776),("storage_capacity_bytes",1125899906842624)):
            if field in hardware and (type(hardware[field]) is not int or hardware[field] < 0 or hardware[field] > maximum):
                raise FleetInvalid("inventory_schema_invalid")
        for field in ("architecture",):
            if field in hardware and (not isinstance(hardware[field],str) or not 1 <= len(hardware[field]) <= 32):
                raise FleetInvalid("inventory_schema_invalid")
        for field in ("os_release","os_build"):
            if field in software and (not isinstance(software[field],str) or len(software[field]) > 128):
                raise FleetInvalid("inventory_schema_invalid")
        packages = software.get("installed_packages", [])
        if not isinstance(packages,list) or len(packages) > 1000:
            raise FleetInvalid("inventory_schema_invalid")
        for package in packages:
            if (not isinstance(package,dict) or set(package) != {"name","version"}
                    or not isinstance(package["name"],str) or not 1 <= len(package["name"]) <= 128
                    or not isinstance(package["version"],str) or not 1 <= len(package["version"]) <= 128):
                raise FleetInvalid("inventory_schema_invalid")
        if "agent_status" in health and health["agent_status"] not in {"healthy","degraded","unhealthy"}:
            raise FleetInvalid("inventory_schema_invalid")
        if "last_boot_at" in health:
            _parse_stamp(health["last_boot_at"])
        if "reported_capabilities" in health and (not isinstance(health["reported_capabilities"],list)
                or len(health["reported_capabilities"]) > 64
                or any(not isinstance(item,str) or not re.fullmatch(r"[a-z][a-z0-9._-]{0,63}",item) for item in health["reported_capabilities"])):
            raise FleetInvalid("inventory_schema_invalid")
        encoded = json.dumps(snapshot, separators=(",",":"), sort_keys=True)
        if len(encoded.encode()) > 256 * 1024:
            raise FleetInvalid("inventory_too_large")
        now = _stamp(self.clock())
        with self._connect() as db:
            row = db.execute("SELECT * FROM fleet_devices WHERE device_id=? AND tenant_id=?",
                             (device.device_id,device.tenant_id)).fetchone()
            if (not row or row["lifecycle_state"] != "active"
                    or row["key_thumbprint"] != device.key_thumbprint):
                raise FleetDenied("device_not_active")
            if row["platform"] != snapshot["platform"]:
                raise FleetDenied("inventory_platform_mismatch")
            if snapshot["sequence"] <= row["inventory_sequence"]:
                raise FleetDenied("inventory_sequence_replayed")
            db.execute("INSERT INTO fleet_inventory VALUES (?,?,?,?)",
                       (device.device_id,snapshot["sequence"],now,encoded))
            db.execute("UPDATE fleet_devices SET inventory_sequence=?,last_seen_at=?,updated_at=? WHERE device_id=?",
                       (snapshot["sequence"],now,now,device.device_id))
            self._audit(db,device.tenant_id,device.device_id,device.device_id,
                        "device.inventory_received","allow",str(uuid.uuid4()))

    def list_devices(self, admin: FleetAdminContext, *, limit: int = 100) -> list[dict]:
        self._admin(admin)
        if type(limit) is not int or not 1 <= limit <= 500:
            raise FleetInvalid("invalid_device_page_size")
        with self._connect() as db:
            rows = db.execute("""SELECT device_id,platform,lifecycle_state,device_label,
                agent_version,created_at,updated_at,last_seen_at FROM fleet_devices
                WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""",
                (admin.tenant_id,limit)).fetchall()
            return [dict(row) for row in rows]
