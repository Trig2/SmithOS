"""Device client-certificate issuance and trust lifecycle.

The service stores certificates and revocation state, never CA private keys.
Production deployments must provide a signer backed by an HSM/KMS or external CA.
The included signer protocol is deliberately adapter-oriented; this module does
not load private keys from the fleet database or configuration files.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import uuid
from typing import Protocol

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from .service import DeviceAuthContext, DeviceFleetService, FleetDenied, FleetInvalid, _verify
from .signing import CertificateExtensionSpec, CertificateSigningRequest
from .x509_der import encode_sequence, encode_tlv


DEVICE_ID_OID = ObjectIdentifier("1.3.6.1.4.1.55555.1.1")
DEVICE_URI_PREFIX = "urn:smithos:device:"
ALLOWED_REVOCATION_REASONS = {"unspecified", "key_compromise", "superseded", "device_retired"}


class CertificateAuthorityError(Exception):
    """Base class for certificate authority failures."""


class CertificateDenied(CertificateAuthorityError):
    """Certificate authentication or lifecycle denial."""


class CertificateInvalid(CertificateAuthorityError):
    """Invalid certificate request or configuration."""


class CertificateSigner(Protocol):
    """Signing adapter; implementations may call an HSM, KMS, or external CA."""

    @property
    def issuer_certificate(self) -> x509.Certificate: ...

    def sign(self, builder: x509.CertificateBuilder) -> x509.Certificate: ...


@dataclass(frozen=True)
class CertificateResult:
    device_id: str
    certificate_pem: str
    fingerprint_sha256: str
    serial_number: str
    not_before: str
    not_after: str


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _private_database(path: str | Path) -> str:
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = target.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise CertificateInvalid("certificate_state_directory_must_be_private")
    if target.is_symlink():
        raise CertificateInvalid("certificate_database_must_not_be_symlink")
    if target.exists():
        info = target.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise CertificateInvalid("certificate_database_must_be_private")
    return str(target)


def _spki_thumbprint(key) -> str:
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _verify_signature(cert: x509.Certificate, public_key) -> None:
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(cert.signature, cert.tbs_certificate_bytes,
                              padding.PKCS1v15(), cert.signature_hash_algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(cert.signature, cert.tbs_certificate_bytes,
                              ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public_key.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            raise CertificateInvalid("unsupported_ca_public_key")
    except CertificateInvalid:
        raise
    except Exception as exc:
        raise CertificateDenied("certificate_signature_invalid") from exc


class DeviceCertificateAuthority:
    """Issue, renew, revoke, and authenticate device client certificates.

    Single-root operation remains the default. An optional IssuerTrustStore
    plus fingerprint-keyed signer map enables explicit multi-root overlap.
    Chain building, CRL/OCSP publication, external CA protocols, and hardware
    key custody remain deployment integrations and are not claimed here.
    """

    def __init__(self, database: str | Path, fleet: DeviceFleetService,
                 signer: CertificateSigner, *,
                 clock=lambda: datetime.now(timezone.utc),
                 default_ttl: timedelta = timedelta(days=7),
                 maximum_ttl: timedelta = timedelta(days=30),
                 issuer_trust_store=None,
                 issuer_signers: dict[str, CertificateSigner] | None = None):
        if not isinstance(fleet, DeviceFleetService):
            raise ValueError("DeviceFleetService is required")
        if not timedelta(minutes=5) <= default_ttl <= maximum_ttl <= timedelta(days=30):
            raise ValueError("certificate TTL must be 5 minutes to 30 days")
        if not isinstance(signer.issuer_certificate, x509.Certificate):
            raise ValueError("signer must expose an X.509 issuer certificate")
        self.clock = clock
        self._validate_root(signer.issuer_certificate, now=self.clock())
        self.database = _private_database(database)
        self.fleet = fleet
        self.signer = signer
        self.issuer_trust_store = issuer_trust_store
        self.issuer_signers = dict(issuer_signers or {})
        configured_fp = signer.issuer_certificate.fingerprint(hashes.SHA256()).hex()
        if issuer_trust_store is not None:
            # The initial legacy signer remains the fallback only when it is
            # explicitly registered as the active issuer in the trust store.
            self.issuer_signers.setdefault(configured_fp, signer)
            for fingerprint, configured_signer in self.issuer_signers.items():
                if (not isinstance(fingerprint, str)
                        or not isinstance(configured_signer.issuer_certificate, x509.Certificate)
                        or configured_signer.issuer_certificate.fingerprint(hashes.SHA256()).hex() != fingerprint):
                    raise CertificateInvalid("issuer_signer_fingerprint_mismatch")
            active = issuer_trust_store.active_issuer()
            if active["fingerprint"] not in self.issuer_signers:
                raise CertificateInvalid("active_issuer_signer_not_configured")
        elif self.issuer_signers:
            raise CertificateInvalid("issuer_signers_require_trust_store")
        self.default_ttl = default_ttl
        self.maximum_ttl = maximum_ttl
        existed = Path(self.database).exists()
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS device_certificates (
                    fingerprint TEXT PRIMARY KEY,
                    serial_number TEXT NOT NULL UNIQUE,
                    device_id TEXT NOT NULL,
                    key_thumbprint TEXT NOT NULL,
                    certificate_pem TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked','superseded')),
                    issued_at TEXT NOT NULL,
                    not_after TEXT NOT NULL,
                    revoked_at TEXT,
                    revocation_reason TEXT,
                    issuer_fingerprint TEXT
                )
            """)
            certificate_columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(device_certificates)"
            )}
            if "issuer_fingerprint" not in certificate_columns:
                db.execute("ALTER TABLE device_certificates ADD COLUMN issuer_fingerprint TEXT")
            # Backfill only from the explicitly configured legacy issuer. Every
            # stored certificate must cryptographically verify before migration.
            legacy_rows = db.execute(
                "SELECT fingerprint,certificate_pem FROM device_certificates "
                "WHERE issuer_fingerprint IS NULL"
            ).fetchall()
            configured_issuer = signer.issuer_certificate
            configured_issuer_fingerprint = configured_issuer.fingerprint(hashes.SHA256()).hex()
            for legacy_row in legacy_rows:
                try:
                    legacy_certificate = x509.load_pem_x509_certificate(
                        legacy_row["certificate_pem"].encode("ascii")
                    )
                    if legacy_certificate.issuer != configured_issuer.subject:
                        raise CertificateInvalid("legacy_certificate_issuer_migration_failed")
                    _verify_signature(legacy_certificate, configured_issuer.public_key())
                except CertificateInvalid:
                    raise
                except Exception as exc:
                    raise CertificateInvalid("legacy_certificate_issuer_migration_failed") from exc
                db.execute(
                    "UPDATE device_certificates SET issuer_fingerprint=? "
                    "WHERE fingerprint=? AND issuer_fingerprint IS NULL",
                    (configured_issuer_fingerprint, legacy_row["fingerprint"]),
                )
            db.execute("CREATE INDEX IF NOT EXISTS idx_device_certificates_device ON device_certificates(device_id,status)")
            db.execute("""CREATE TABLE IF NOT EXISTS certificate_delivery_challenges (
                challenge_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                key_thumbprint TEXT NOT NULL,
                challenge_digest TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed_at TEXT,
                failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK(failed_attempts BETWEEN 0 AND 3)
            )""")
            columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(certificate_delivery_challenges)"
            )}
            if "failed_attempts" not in columns:
                db.execute(
                    "ALTER TABLE certificate_delivery_challenges "
                    "ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0 "
                    "CHECK(failed_attempts BETWEEN 0 AND 3)"
                )
            db.execute("CREATE INDEX IF NOT EXISTS idx_certificate_delivery_device ON certificate_delivery_challenges(device_id,expires_at)")
            db.execute("""CREATE TABLE IF NOT EXISTS certificate_delivery_events (
                event_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                challenge_id TEXT NOT NULL,
                event_type TEXT NOT NULL CHECK(event_type IN (
                    'challenge_created', 'proof_rejected', 'challenge_exhausted',
                    'proof_denied', 'certificate_delivered'
                )),
                occurred_at TEXT NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_certificate_delivery_events_device ON certificate_delivery_events(device_id,occurred_at)")
            db.execute("""
                CREATE TABLE IF NOT EXISTS certificate_revocation_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    fingerprint TEXT NOT NULL UNIQUE,
                    serial_number TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    reason TEXT NOT NULL CHECK(reason IN (
                        'unspecified', 'key_compromise', 'superseded', 'device_retired'
                    )),
                    occurred_at TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TRIGGER IF NOT EXISTS certificate_revocation_events_no_update
                BEFORE UPDATE ON certificate_revocation_events
                BEGIN SELECT RAISE(ABORT, 'revocation_events_are_immutable'); END
            """)
            db.execute("""
                CREATE TRIGGER IF NOT EXISTS certificate_revocation_events_no_delete
                BEFORE DELETE ON certificate_revocation_events
                BEGIN SELECT RAISE(ABORT, 'revocation_events_are_immutable'); END
            """)

        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @staticmethod
    def _validate_root(root: x509.Certificate, *, now: datetime) -> None:
        if now.tzinfo is None or now.utcoffset() is None:
            raise CertificateInvalid("timezone_aware_clock_required")
        try:
            constraints_ext = root.extensions.get_extension_for_class(x509.BasicConstraints)
            usage_ext = root.extensions.get_extension_for_class(x509.KeyUsage)
            constraints = constraints_ext.value
            usage = usage_ext.value
        except x509.ExtensionNotFound as exc:
            raise CertificateInvalid("ca_certificate_missing_constraints_or_key_usage") from exc
        moment = now.astimezone(timezone.utc).replace(tzinfo=None)
        expected_extensions = {
            x509.ExtensionOID.BASIC_CONSTRAINTS,
            x509.ExtensionOID.KEY_USAGE,
        }
        try:
            extension_oids = {item.oid for item in root.extensions}
        except x509.DuplicateExtension as exc:
            raise CertificateInvalid("configured_ca_has_duplicate_extensions") from exc
        if (extension_oids != expected_extensions
                or not constraints_ext.critical or not usage_ext.critical
                or not constraints.ca or constraints.path_length != 0
                or not usage.digital_signature or usage.content_commitment
                or usage.key_encipherment or usage.data_encipherment
                or usage.key_agreement or not usage.key_cert_sign
                or not usage.crl_sign
                or root.subject != root.issuer
                or root.not_valid_before > moment or root.not_valid_after <= moment):
            raise CertificateInvalid("configured_certificate_must_match_strict_current_root_profile")
        _verify_signature(root, root.public_key())

    def _ensure_issuer_current(self) -> x509.Certificate:
        if self.issuer_trust_store is not None:
            active = self.issuer_trust_store.active_issuer()
            signer = self.issuer_signers.get(active["fingerprint"])
            if signer is None:
                raise CertificateInvalid("active_issuer_signer_not_configured")
            issuer = signer.issuer_certificate
            if issuer.fingerprint(hashes.SHA256()).hex() != active["fingerprint"]:
                raise CertificateInvalid("active_issuer_signer_mismatch")
        else:
            issuer = self.signer.issuer_certificate
        if not isinstance(issuer, x509.Certificate):
            raise CertificateInvalid("issuer_certificate_unavailable")
        self._validate_root(issuer, now=self.clock())
        return issuer

    def _signer_for_issuer(self, issuer: x509.Certificate) -> CertificateSigner:
        fingerprint = issuer.fingerprint(hashes.SHA256()).hex()
        if self.issuer_trust_store is None:
            return self.signer
        signer = self.issuer_signers.get(fingerprint)
        if signer is None:
            raise CertificateInvalid("issuer_signer_not_configured")
        return signer

    def _trusted_issuer_for_authentication(self, fingerprint: str) -> x509.Certificate:
        if self.issuer_trust_store is None:
            issuer = self._ensure_issuer_current()
            if issuer.fingerprint(hashes.SHA256()).hex() != fingerprint:
                raise CertificateDenied("device_certificate_issuer_mismatch")
            return issuer
        for record in self.issuer_trust_store.trusted_issuers():
            if record["fingerprint"] == fingerprint:
                issuer = x509.load_pem_x509_certificate(record["certificate_pem"].encode("ascii"))
                self._validate_root(issuer, now=self.clock())
                if issuer.fingerprint(hashes.SHA256()).hex() != fingerprint:
                    raise CertificateInvalid("issuer_registry_fingerprint_mismatch")
                return issuer
        raise CertificateDenied("device_certificate_issuer_not_trusted")

    def renew(self, device_id: str, current_fingerprint: str, *,
              ttl: timedelta | None = None) -> CertificateResult:
        if not isinstance(current_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", current_fingerprint):
            raise CertificateInvalid("invalid_current_certificate_fingerprint")
        with self._connect() as db:
            current = db.execute(
                "SELECT * FROM device_certificates WHERE fingerprint=? AND device_id=? AND status='active'",
                (current_fingerprint, device_id)
            ).fetchone()
        if not current:
            raise CertificateDenied("current_device_certificate_not_active")
        result = self.issue(device_id, ttl=ttl, _replacing=current_fingerprint)
        return result

    def revoke(self, fingerprint: str, *, reason: str = "unspecified") -> None:
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise CertificateInvalid("invalid_certificate_fingerprint")
        if reason not in ALLOWED_REVOCATION_REASONS:
            raise CertificateInvalid("invalid_revocation_reason")
        now = _stamp(self.clock())
        with self._connect() as db:
            row = db.execute(
                "SELECT fingerprint,serial_number,device_id FROM device_certificates "
                "WHERE fingerprint=? AND status='active'",
                (fingerprint,),
            ).fetchone()
            if not row:
                raise CertificateDenied("active_certificate_not_found")
            db.execute(
                "UPDATE device_certificates SET status='revoked',revoked_at=?,"
                "revocation_reason=? WHERE fingerprint=? AND status='active'",
                (now, reason, fingerprint),
            )
            db.execute(
                "INSERT INTO certificate_revocation_events "
                "(event_id,fingerprint,serial_number,device_id,reason,occurred_at) "
                "VALUES (?,?,?,?,?,?)",
                (str(uuid.uuid4()), row["fingerprint"], row["serial_number"],
                 row["device_id"], reason, now),
            )

    def revocation_events(self, *, after_sequence: int = 0,
                          limit: int = 100) -> list[dict[str, object]]:
        """Return an ordered, bounded revocation feed for trusted distribution workers."""
        if (not isinstance(after_sequence, int) or isinstance(after_sequence, bool)
                or after_sequence < 0):
            raise CertificateInvalid("invalid_revocation_cursor")
        if (not isinstance(limit, int) or isinstance(limit, bool)
                or not 1 <= limit <= 500):
            raise CertificateInvalid("invalid_revocation_page_size")
        with self._connect() as db:
            rows = db.execute(
                "SELECT sequence,event_id,fingerprint,serial_number,device_id,reason,occurred_at "
                "FROM certificate_revocation_events WHERE sequence>? "
                "ORDER BY sequence ASC LIMIT ?",
                (after_sequence, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def authenticate(self, certificate_pem: str) -> DeviceAuthContext:
        if not isinstance(certificate_pem, str) or not 1 <= len(certificate_pem) <= 32768:
            raise CertificateDenied("device_certificate_invalid")
        try:
            certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
        except (ValueError, UnicodeError) as exc:
            raise CertificateDenied("device_certificate_invalid") from exc
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        with self._connect() as db:
            row = db.execute("SELECT * FROM device_certificates WHERE fingerprint=?",
                             (fingerprint,)).fetchone()
        if not row or row["status"] != "active":
            raise CertificateDenied("device_certificate_revoked_or_unknown")
        now = self.clock().astimezone(timezone.utc)
        if certificate.not_valid_before.replace(tzinfo=timezone.utc) > now or certificate.not_valid_after.replace(tzinfo=timezone.utc) <= now:
            raise CertificateDenied("device_certificate_expired_or_not_yet_valid")
        issuer_fingerprint = row["issuer_fingerprint"]
        if not isinstance(issuer_fingerprint, str):
            raise CertificateDenied("device_certificate_issuer_mismatch")
        issuer = self._trusted_issuer_for_authentication(issuer_fingerprint)
        if certificate.issuer != issuer.subject:
            raise CertificateDenied("device_certificate_issuer_mismatch")
        _verify_signature(certificate, issuer.public_key())
        expected_subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"SmithOS Device {row['device_id']}")
        ])
        self._validate_issued_certificate(
            certificate, issuer=issuer, subject=expected_subject,
            public_key=certificate.public_key(), serial=certificate.serial_number,
            not_before=certificate.not_valid_before.replace(tzinfo=timezone.utc),
            not_after=certificate.not_valid_after.replace(tzinfo=timezone.utc),
            device_id=row["device_id"],
            allow_legacy_device_id_encoding=True,
        )
        device_key_thumbprint = _spki_thumbprint(certificate.public_key())
        if device_key_thumbprint != row["key_thumbprint"]:
            raise CertificateDenied("device_certificate_key_mismatch")
        with self.fleet._connect() as fleet_db:
            device = fleet_db.execute(
                "SELECT tenant_id,lifecycle_state,key_thumbprint FROM fleet_devices WHERE device_id=?",
                (row["device_id"],)
            ).fetchone()
        if (not device or device["lifecycle_state"] != "active"
                or device["key_thumbprint"] != device_key_thumbprint):
            raise CertificateDenied("device_not_active")
        return DeviceAuthContext(row["device_id"], device["tenant_id"],
                                 device_key_thumbprint, True)

    @staticmethod
    def _validate_issued_certificate(certificate: x509.Certificate, *,
                                     issuer: x509.Certificate,
                                     subject: x509.Name,
                                     public_key,
                                     serial: int,
                                     not_before: datetime,
                                     not_after: datetime,
                                     device_id: str,
                                     allow_legacy_device_id_encoding: bool = False) -> None:
        """Reject signer output that differs from the exact SmithOS leaf profile."""
        if (certificate.issuer != issuer.subject
                or certificate.subject != subject
                or certificate.serial_number != serial
                or _spki_thumbprint(certificate.public_key()) != _spki_thumbprint(public_key)):
            raise CertificateDenied("signer_returned_unexpected_certificate")
        issued_before = certificate.not_valid_before.replace(tzinfo=timezone.utc)
        issued_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)
        if (issued_before != not_before.replace(microsecond=0)
                or issued_after != not_after.replace(microsecond=0)):
            raise CertificateDenied("signer_returned_unexpected_validity")
        try:
            extensions = {item.oid: item for item in certificate.extensions}
            constraints = extensions[x509.ExtensionOID.BASIC_CONSTRAINTS]
            usage = extensions[x509.ExtensionOID.KEY_USAGE]
            eku = extensions[x509.ExtensionOID.EXTENDED_KEY_USAGE]
            sans = extensions[x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME]
            ski = extensions[x509.ExtensionOID.SUBJECT_KEY_IDENTIFIER]
            aki = extensions[x509.ExtensionOID.AUTHORITY_KEY_IDENTIFIER]
            device_extension = extensions[DEVICE_ID_OID]
        except (KeyError, x509.ExtensionNotFound) as exc:
            raise CertificateDenied("signer_returned_incomplete_certificate_profile") from exc
        expected_oids = {
            x509.ExtensionOID.BASIC_CONSTRAINTS,
            x509.ExtensionOID.KEY_USAGE,
            x509.ExtensionOID.EXTENDED_KEY_USAGE,
            x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
            x509.ExtensionOID.SUBJECT_KEY_IDENTIFIER,
            x509.ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
            DEVICE_ID_OID,
        }
        if set(extensions) != expected_oids:
            raise CertificateDenied("signer_returned_unexpected_certificate_extensions")
        key_usage = usage.value
        expected_uri = DEVICE_URI_PREFIX + device_id
        expected_aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(
            issuer.public_key()
        ).key_identifier
        if (not constraints.critical or constraints.value.ca
                or constraints.value.path_length is not None
                or not usage.critical or not key_usage.digital_signature
                or key_usage.content_commitment or key_usage.key_encipherment
                or key_usage.data_encipherment or key_usage.key_agreement
                or key_usage.key_cert_sign or key_usage.crl_sign
                or eku.critical or list(eku.value) != [ExtendedKeyUsageOID.CLIENT_AUTH]
                or sans.critical
                or sans.value.get_values_for_type(x509.UniformResourceIdentifier) != [expected_uri]
                or ski.critical
                or ski.value.digest != x509.SubjectKeyIdentifier.from_public_key(public_key).digest
                or aki.critical or aki.value.key_identifier != expected_aki
                or device_extension.critical
                or not isinstance(device_extension.value, x509.UnrecognizedExtension)
                or not (
                    device_extension.value.value == encode_tlv(0x16, device_id.encode("ascii"))
                    or (
                        allow_legacy_device_id_encoding
                        and device_extension.value.value == device_id.encode("ascii")
                    )
                )):
            raise CertificateDenied("signer_returned_unexpected_certificate_profile")

    def issue(self, device_id: str, *, ttl: timedelta | None = None,
              _replacing: str | None = None) -> CertificateResult:
        """Issue a certificate; _replacing is reserved for atomic renewal."""
        if ttl is None:
            ttl = self.default_ttl
        if not isinstance(ttl, timedelta) or not timedelta(minutes=5) <= ttl <= self.maximum_ttl:
            raise CertificateInvalid("certificate_ttl_out_of_bounds")
        try:
            device_uuid = str(uuid.UUID(device_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise CertificateInvalid("invalid_device_id") from exc
        with self.fleet._connect() as fleet_db:
            device = fleet_db.execute(
                "SELECT device_id,lifecycle_state,public_key_pem,key_thumbprint FROM fleet_devices WHERE device_id=?",
                (device_uuid,)
            ).fetchone()
        if not device or device["lifecycle_state"] not in {"pending", "active"}:
            raise CertificateDenied("device_not_eligible_for_certificate")
        public_key = serialization.load_pem_public_key(device["public_key_pem"].encode("ascii"))
        if _spki_thumbprint(public_key) != device["key_thumbprint"]:
            raise CertificateDenied("registered_device_key_mismatch")
        now = self.clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise CertificateInvalid("timezone_aware_clock_required")
        # X.509 Time values are encoded to whole-second precision. Normalize
        # before building either legacy or immutable-contract certificates so
        # the authority validates exactly the validity interval that is signed.
        not_before = (now.astimezone(timezone.utc) - timedelta(seconds=30)).replace(microsecond=0)
        not_after = (now.astimezone(timezone.utc) + ttl).replace(microsecond=0)
        issuer = self._ensure_issuer_current()
        signer = self._signer_for_issuer(issuer)
        serial = x509.random_serial_number()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"SmithOS Device {device_uuid}")])
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject)
            .public_key(public_key).serial_number(serial)
            .not_valid_before(not_before.replace(tzinfo=None)).not_valid_after(not_after.replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=None, decipher_only=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(DEVICE_URI_PREFIX + device_uuid)]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
            .add_extension(x509.UnrecognizedExtension(DEVICE_ID_OID, encode_tlv(0x16, device_uuid.encode("ascii"))), critical=False))
        sign_request = getattr(signer, "sign_request", None)
        if callable(sign_request):
            # The immutable contract is the preferred path for opaque signers.
            # The authority, not the signer, validates every returned field.
            spki = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            aki_value = x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer.public_key()
            ).key_identifier
            uri_der = encode_sequence(
                encode_tlv(0x86, (DEVICE_URI_PREFIX + device_uuid).encode("ascii"))
            )
            extensions = (
                CertificateExtensionSpec("2.5.29.19", True, bytes.fromhex("3000")),
                CertificateExtensionSpec("2.5.29.15", True, bytes.fromhex("03020780")),
                CertificateExtensionSpec("2.5.29.37", False,
                                          bytes.fromhex("300a06082b06010505070302")),
                CertificateExtensionSpec("2.5.29.17", False, uri_der),
                CertificateExtensionSpec(
                    "2.5.29.14", False,
                    encode_tlv(0x04, x509.SubjectKeyIdentifier.from_public_key(public_key).digest),
                ),
                CertificateExtensionSpec(
                    "2.5.29.35", False,
                    encode_sequence(encode_tlv(0x80, aki_value)),
                ),
                CertificateExtensionSpec(
                    DEVICE_ID_OID.dotted_string, False,
                    encode_tlv(0x16, device_uuid.encode("ascii")),
                ),
            )
            request = CertificateSigningRequest(
                issuer_certificate_der=issuer.public_bytes(serialization.Encoding.DER),
                device_public_key_spki_der=spki,
                device_id=device_uuid,
                subject_rfc4514=subject.rfc4514_string(),
                serial_number=serial,
                not_before=not_before.replace(microsecond=0),
                not_after=not_after.replace(microsecond=0),
                extensions=extensions,
            )
            try:
                signed_der = sign_request(request)
                certificate = x509.load_der_x509_certificate(signed_der)
            except Exception as exc:
                raise CertificateDenied("signer_returned_invalid_certificate") from exc
        else:
            # Compatibility for existing local/test signers using cryptography's
            # CertificateBuilder API. Production opaque signers use sign_request.
            certificate = signer.sign(builder)
        if not isinstance(certificate, x509.Certificate):
            raise CertificateDenied("signer_returned_invalid_certificate")
        self._validate_issued_certificate(
            certificate, issuer=issuer, subject=subject, public_key=public_key,
            serial=serial, not_before=not_before, not_after=not_after,
            device_id=device_uuid,
        )
        _verify_signature(certificate, issuer.public_key())
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        with self._connect() as db:
            if _replacing is None:
                active = db.execute("SELECT 1 FROM device_certificates WHERE device_id=? AND status='active'",
                                    (device_uuid,)).fetchone()
                if active:
                    raise CertificateDenied("active_device_certificate_already_exists_use_renew")
            else:
                current = db.execute("SELECT 1 FROM device_certificates WHERE fingerprint=? AND device_id=? AND status='active'",
                                      (_replacing, device_uuid)).fetchone()
                if not current:
                    raise CertificateDenied("current_device_certificate_not_active")
                db.execute("UPDATE device_certificates SET status='superseded',revoked_at=?,revocation_reason='superseded' WHERE fingerprint=?",
                           (_stamp(now), _replacing))
            issuer_fingerprint = issuer.fingerprint(hashes.SHA256()).hex()
            db.execute(
                "INSERT INTO device_certificates "
                "(fingerprint,serial_number,device_id,key_thumbprint,certificate_pem,status,"
                "issued_at,not_after,revoked_at,revocation_reason,issuer_fingerprint) "
                "VALUES (?,?,?,?,?,'active',?,?,NULL,NULL,?)",
                (fingerprint, format(serial, "x"), device_uuid, device["key_thumbprint"],
                 pem, _stamp(now), _stamp(not_after), issuer_fingerprint),
            )
        return CertificateResult(device_uuid, pem, fingerprint, format(serial, "x"),
                                 _stamp(not_before), _stamp(not_after))

    def begin_certificate_delivery(self, device_id: str, *, challenge_ttl: timedelta = timedelta(minutes=2)) -> dict:
        """Create a one-time proof challenge for retrieving an issued certificate."""
        if not isinstance(challenge_ttl, timedelta) or not timedelta(seconds=15) <= challenge_ttl <= timedelta(minutes=5):
            raise CertificateInvalid("certificate_delivery_ttl_invalid")
        try:
            device_uuid = str(uuid.UUID(device_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise CertificateInvalid("invalid_device_id") from exc
        now = self.clock()
        with self.fleet._connect() as fleet_db:
            device = fleet_db.execute("SELECT lifecycle_state,key_thumbprint FROM fleet_devices WHERE device_id=?", (device_uuid,)).fetchone()
        if not device or device["lifecycle_state"] not in {"pending", "active"}:
            raise CertificateDenied("device_not_eligible_for_certificate_delivery")
        with self._connect() as db:
            outstanding = db.execute(
                "SELECT COUNT(*) FROM certificate_delivery_challenges "
                "WHERE device_id=? AND consumed_at IS NULL AND expires_at>?",
                (device_uuid, _stamp(now)),
            ).fetchone()[0]
            if outstanding >= 5:
                raise CertificateDenied("certificate_delivery_rate_limited")
            certificate = db.execute("SELECT fingerprint,key_thumbprint FROM device_certificates WHERE device_id=? AND status='active' AND not_after>? ORDER BY issued_at DESC LIMIT 1", (device_uuid, _stamp(now))).fetchone()
            if not certificate or certificate["key_thumbprint"] != device["key_thumbprint"]:
                raise CertificateDenied("active_device_certificate_not_found")
            challenge_id = str(uuid.uuid4())
            challenge = secrets.token_bytes(32)
            db.execute("INSERT INTO certificate_delivery_challenges VALUES (?,?,?,?,?,?,NULL,0)", (challenge_id, device_uuid, certificate["fingerprint"], device["key_thumbprint"], hashlib.sha256(challenge).hexdigest(), _stamp(now + challenge_ttl)))
            db.execute(
                "INSERT INTO certificate_delivery_events VALUES (?,?,?,?,?)",
                (str(uuid.uuid4()), device_uuid, challenge_id, "challenge_created", _stamp(now)),
            )
        import base64
        return {"schema_version": "1.0", "challenge_id": challenge_id, "challenge": base64.urlsafe_b64encode(challenge).rstrip(b"=").decode("ascii"), "device_id": device_uuid, "certificate_fingerprint": certificate["fingerprint"], "key_thumbprint": device["key_thumbprint"], "expires_at": _stamp(now + challenge_ttl)}

    def complete_certificate_delivery(self, device_id: str, *, challenge_id: str, signature: str) -> CertificateResult:
        """Return the active certificate after proof; burn challenges after three bad proofs."""
        import base64
        try:
            device_uuid = str(uuid.UUID(device_id))
            challenge_uuid = str(uuid.UUID(challenge_id))
            if not isinstance(signature, str) or not re.fullmatch(r"[A-Za-z0-9_-]{86,1366}", signature):
                raise ValueError("signature")
            raw_signature = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
            if len(raw_signature) < 64 or len(raw_signature) > 1024:
                raise ValueError("signature")
        except (ValueError, TypeError, AttributeError) as exc:
            raise CertificateInvalid("certificate_delivery_proof_invalid") from exc
        now = self.clock()
        denied = False
        result = None
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM certificate_delivery_challenges WHERE challenge_id=? AND device_id=?",
                (challenge_uuid, device_uuid),
            ).fetchone()
            if (not row or row["consumed_at"] is not None
                    or _stamp(now) >= row["expires_at"] or row["failed_attempts"] >= 3):
                denied = True
            else:
                with self.fleet._connect() as fleet_db:
                    device = fleet_db.execute(
                        "SELECT lifecycle_state,public_key_pem,key_thumbprint FROM fleet_devices WHERE device_id=?",
                        (device_uuid,),
                    ).fetchone()
                certificate = db.execute(
                    "SELECT * FROM device_certificates WHERE fingerprint=? AND device_id=? "
                    "AND status='active' AND not_after>?",
                    (row["fingerprint"], device_uuid, _stamp(now)),
                ).fetchone()
                if (not device or device["lifecycle_state"] not in {"pending", "active"}
                        or not certificate or device["key_thumbprint"] != row["key_thumbprint"]
                        or certificate["key_thumbprint"] != row["key_thumbprint"]):
                    denied = True
                else:
                    public_key = serialization.load_pem_public_key(device["public_key_pem"].encode("ascii"))
                    message = (
                        "SmithOS-Device-Cert-Delivery-v1:" + challenge_uuid + ":"
                        + row["challenge_digest"] + ":" + device_uuid + ":"
                        + row["fingerprint"] + ":" + row["key_thumbprint"]
                    ).encode("ascii")
                    try:
                        _verify(public_key, raw_signature, message)
                    except FleetDenied:
                        attempts = row["failed_attempts"] + 1
                        db.execute(
                            "UPDATE certificate_delivery_challenges SET failed_attempts=?, "
                            "consumed_at=CASE WHEN ?>=3 THEN ? ELSE consumed_at END "
                            "WHERE challenge_id=? AND consumed_at IS NULL",
                            (attempts, attempts, _stamp(now), challenge_uuid),
                        )
                        db.execute(
                            "INSERT INTO certificate_delivery_events VALUES (?,?,?,?,?)",
                            (str(uuid.uuid4()), device_uuid, challenge_uuid,
                             "challenge_exhausted" if attempts >= 3 else "proof_rejected",
                             _stamp(now)),
                        )
                        denied = True
                    else:
                        updated = db.execute(
                            "UPDATE certificate_delivery_challenges SET consumed_at=? "
                            "WHERE challenge_id=? AND consumed_at IS NULL",
                            (_stamp(now), challenge_uuid),
                        )
                        if updated.rowcount != 1:
                            denied = True
                        else:
                            result = CertificateResult(
                                device_uuid, certificate["certificate_pem"],
                                certificate["fingerprint"], certificate["serial_number"],
                                certificate["issued_at"], certificate["not_after"],
                            )
                            db.execute(
                                "INSERT INTO certificate_delivery_events VALUES (?,?,?,?,?)",
                                (str(uuid.uuid4()), device_uuid, challenge_uuid,
                                 "certificate_delivered", _stamp(now)),
                            )
        if denied or result is None:
            raise CertificateDenied("certificate_delivery_proof_denied")
        return result

    def list_status(self, device_id: str) -> list[dict]:
        try:
            device_uuid = str(uuid.UUID(device_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise CertificateInvalid("invalid_device_id") from exc
        with self._connect() as db:
            rows = db.execute(
                "SELECT fingerprint,serial_number,status,issued_at,not_after,revoked_at,revocation_reason "
                "FROM device_certificates WHERE device_id=? ORDER BY issued_at DESC", (device_uuid,)
            ).fetchall()
        return [dict(row) for row in rows]


class DeviceCertificateVerifier:
    """Read-only mTLS verifier using issuer fingerprints and local revocation state.

    This component never constructs a CA authority, mutates certificate state,
    or has access to a signing adapter/private key. With an issuer trust store,
    active and retiring roots are accepted; staged, retired, and compromised
    roots are rejected. The legacy issuer_certificate argument remains
    supported for explicitly configured single-root deployments.
    """

    def __init__(self, database: str | Path, fleet: DeviceFleetService,
                 issuer_certificate: x509.Certificate | None = None, *,
                 issuer_trust_store=None,
                 clock=lambda: datetime.now(timezone.utc)):
        if not isinstance(fleet, DeviceFleetService):
            raise ValueError("DeviceFleetService is required")
        if issuer_certificate is None and issuer_trust_store is None:
            raise ValueError("an issuer certificate or trust store is required")
        if issuer_certificate is not None:
            DeviceCertificateAuthority._validate_root(issuer_certificate, now=clock())
        self.database = str(Path(database))
        self.fleet = fleet
        self.issuer_certificate = issuer_certificate
        self.issuer_trust_store = issuer_trust_store
        self.clock = clock
        target = Path(self.database)
        if target.is_symlink() or not target.is_file():
            raise CertificateInvalid("certificate_database_unavailable")
        info = target.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise CertificateInvalid("certificate_database_must_be_private")

    def _connect_readonly(self):
        return sqlite3.connect(
            f"file:{Path(self.database).resolve()}?mode=ro", uri=True, timeout=2
        )

    def _issuer_for_fingerprint(self, fingerprint: str) -> x509.Certificate:
        if self.issuer_trust_store is not None:
            for record in self.issuer_trust_store.trusted_issuers():
                if record["fingerprint"] == fingerprint:
                    try:
                        issuer = x509.load_pem_x509_certificate(
                            record["certificate_pem"].encode("ascii")
                        )
                        DeviceCertificateAuthority._validate_root(issuer, now=self.clock())
                    except Exception as exc:
                        raise CertificateDenied("device_certificate_issuer_invalid") from exc
                    if issuer.fingerprint(hashes.SHA256()).hex() != fingerprint:
                        raise CertificateDenied("device_certificate_issuer_mismatch")
                    return issuer
            raise CertificateDenied("device_certificate_issuer_not_trusted")
        issuer = self.issuer_certificate
        if issuer is None or issuer.fingerprint(hashes.SHA256()).hex() != fingerprint:
            raise CertificateDenied("device_certificate_issuer_mismatch")
        DeviceCertificateAuthority._validate_root(issuer, now=self.clock())
        return issuer

    def authenticate(self, certificate_pem: str) -> DeviceAuthContext:
        if not isinstance(certificate_pem, str) or not 1 <= len(certificate_pem) <= 32768:
            raise CertificateDenied("device_certificate_invalid")
        try:
            certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
        except (ValueError, UnicodeError) as exc:
            raise CertificateDenied("device_certificate_invalid") from exc
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        try:
            with self._connect_readonly() as db:
                db.row_factory = sqlite3.Row
                row = db.execute(
                    "SELECT * FROM device_certificates WHERE fingerprint=?",
                    (fingerprint,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise CertificateDenied("device_certificate_state_unavailable") from exc
        if not row or row["status"] != "active":
            raise CertificateDenied("device_certificate_revoked_or_unknown")
        now = self.clock()
        if (now.tzinfo is None or now.utcoffset() is None
                or certificate.not_valid_before.replace(tzinfo=timezone.utc) > now.astimezone(timezone.utc)
                or certificate.not_valid_after.replace(tzinfo=timezone.utc) <= now.astimezone(timezone.utc)
                or row["not_after"] <= _stamp(now)):
            raise CertificateDenied("device_certificate_expired_or_not_yet_valid")
        issuer_fingerprint = row["issuer_fingerprint"]
        if not isinstance(issuer_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", issuer_fingerprint):
            raise CertificateDenied("device_certificate_issuer_mismatch")
        issuer = self._issuer_for_fingerprint(issuer_fingerprint)
        if certificate.issuer != issuer.subject:
            raise CertificateDenied("device_certificate_issuer_mismatch")
        _verify_signature(certificate, issuer.public_key())
        device_id = row["device_id"]
        expected_subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"SmithOS Device {device_id}")
        ])
        DeviceCertificateAuthority._validate_issued_certificate(
            certificate, issuer=issuer, subject=expected_subject,
            public_key=certificate.public_key(), serial=certificate.serial_number,
            not_before=certificate.not_valid_before.replace(tzinfo=timezone.utc),
            not_after=certificate.not_valid_after.replace(tzinfo=timezone.utc),
            device_id=device_id, allow_legacy_device_id_encoding=True,
        )
        thumbprint = _spki_thumbprint(certificate.public_key())
        if thumbprint != row["key_thumbprint"]:
            raise CertificateDenied("device_certificate_key_mismatch")
        fleet_path = Path(self.fleet.database)
        if fleet_path.is_symlink() or not fleet_path.is_file():
            raise CertificateDenied("device_registry_unavailable")
        fleet_info = fleet_path.stat()
        if (not stat.S_ISREG(fleet_info.st_mode)
                or fleet_info.st_uid != os.geteuid() or fleet_info.st_mode & 0o077):
            raise CertificateDenied("device_registry_unavailable")
        try:
            with sqlite3.connect(
                f"file:{fleet_path.resolve()}?mode=ro", uri=True, timeout=2
            ) as fleet_db:
                fleet_db.row_factory = sqlite3.Row
                device = fleet_db.execute(
                    "SELECT tenant_id,lifecycle_state,key_thumbprint FROM fleet_devices WHERE device_id=?",
                    (device_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise CertificateDenied("device_registry_unavailable") from exc
        if (not device or device["lifecycle_state"] != "active"
                or device["key_thumbprint"] != thumbprint):
            raise CertificateDenied("device_not_active")
        return DeviceAuthContext(device_id, device["tenant_id"], thumbprint, True)
