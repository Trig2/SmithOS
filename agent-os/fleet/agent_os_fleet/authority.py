"""Offline device certificate issuance and revocation for SmithOS Fleet.

The CA private key is an encrypted PKCS#8 PEM file supplied by the deployment.
This module deliberately has no HTTP listener and never accepts a CA key or
password from a request. Callers must pass the trusted administrator context
created by the Identity Gateway and an existing DeviceFleetService.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .service import (
    DeviceAuthContext, DeviceFleetService, FleetAdminContext, FleetDenied,
    FleetInvalid, _stamp,
)


def _private_file(path: str | Path) -> Path:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise FleetInvalid("ca_file_must_be_regular")
    info = target.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise FleetInvalid("ca_file_must_be_private")
    return target


class DeviceCertificateAuthority:
    """Issue short-lived client certificates for active, registered devices."""

    def __init__(
        self, *, ca_certificate: str | Path, encrypted_ca_private_key: str | Path,
        private_key_password: bytes, database: str | Path,
        clock=lambda: datetime.now(timezone.utc),
        certificate_ttl: timedelta = timedelta(days=30),
    ):
        if not timedelta(hours=1) <= certificate_ttl <= timedelta(days=30):
            raise ValueError("certificate_ttl must be between one hour and 30 days")
        if not isinstance(private_key_password, bytes) or len(private_key_password) < 16:
            raise ValueError("CA private key password must be at least 16 bytes")
        self.clock = clock
        self.certificate_ttl = certificate_ttl
        cert_path = _private_file(ca_certificate)
        key_path = _private_file(encrypted_ca_private_key)
        try:
            self.ca_certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
            self.ca_private_key = serialization.load_pem_private_key(
                key_path.read_bytes(), password=private_key_password
            )
        except (ValueError, TypeError) as exc:
            raise FleetInvalid("ca_material_invalid") from exc
        public = self.ca_certificate.public_key()
        if public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ) != self.ca_private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ):
            raise FleetInvalid("ca_key_certificate_mismatch")
        try:
            constraints = self.ca_certificate.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            usage = self.ca_certificate.extensions.get_extension_for_class(
                x509.KeyUsage
            ).value
        except x509.ExtensionNotFound as exc:
            raise FleetInvalid("ca_extensions_missing") from exc
        if not constraints.ca or not usage.key_cert_sign or not usage.crl_sign:
            raise FleetInvalid("certificate_signing_ca_required")
        self.database = Path(database)
        self.database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = self.database.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise FleetInvalid("ca_state_directory_must_be_private")
        if self.database.is_symlink():
            raise FleetInvalid("ca_database_must_not_be_symlink")
        existed = self.database.exists()
        if existed:
            info = self.database.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise FleetInvalid("ca_database_must_be_private")
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS device_certificates (
                serial_hex TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL, key_thumbprint TEXT NOT NULL,
                not_before TEXT NOT NULL, not_after TEXT NOT NULL,
                revoked_at TEXT, revocation_reason TEXT
            )""")
            db.execute("""CREATE INDEX IF NOT EXISTS idx_device_certs_owner
                ON device_certificates(tenant_id,device_id)""")
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(str(self.database), timeout=10, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @staticmethod
    def _admin(admin: FleetAdminContext):
        if (not isinstance(admin, FleetAdminContext) or admin.authenticated is not True
                or admin.can_manage_devices is not True or not admin.principal_id
                or not admin.tenant_id):
            raise FleetDenied("device_administration_not_authorized")

    @staticmethod
    def _device_public_key(device: dict):
        try:
            pem = device["public_key_pem"]
            return serialization.load_pem_public_key(pem.encode("ascii"))
        except (KeyError, ValueError, TypeError, UnicodeError) as exc:
            raise FleetInvalid("registered_device_key_invalid") from exc

    def issue_for_active_device(
        self, admin: FleetAdminContext, fleet: DeviceFleetService, device_id: str
    ) -> dict:
        return self._issue_for_active_device(admin, fleet, device_id)

    def rotate_for_active_device(
        self, admin: FleetAdminContext, fleet: DeviceFleetService,
        device_id: str, *, supersedes_serial: str,
    ) -> dict:
        if not isinstance(supersedes_serial, str) or not supersedes_serial.isalnum():
            raise FleetInvalid("invalid_certificate_serial")
        return self._issue_for_active_device(
            admin, fleet, device_id, supersedes_serial=supersedes_serial.lower()
        )

    def _issue_for_active_device(
        self, admin: FleetAdminContext, fleet: DeviceFleetService, device_id: str,
        *, supersedes_serial: str | None = None,
    ) -> dict:
        self._admin(admin)
        if not isinstance(fleet, DeviceFleetService):
            raise FleetInvalid("fleet_service_required")
        with fleet._connect() as db:
            row = db.execute(
                "SELECT * FROM fleet_devices WHERE device_id=? AND tenant_id=?",
                (device_id, admin.tenant_id),
            ).fetchone()
        if not row:
            raise FleetDenied("device_not_found")
        if row["lifecycle_state"] != "active":
            raise FleetDenied("device_must_be_active_before_certificate_issuance")
        public_key = self._device_public_key(dict(row))
        der = public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        thumbprint = hashlib.sha256(der).hexdigest()
        if not secrets.compare_digest(thumbprint, row["key_thumbprint"]):
            raise FleetDenied("registered_device_key_mismatch")
        now = self.clock().astimezone(timezone.utc)
        ca_not_before = self.ca_certificate.not_valid_before_utc
        ca_not_after = self.ca_certificate.not_valid_after_utc
        if now < ca_not_before or now >= ca_not_after:
            raise FleetDenied("certificate_authority_outside_validity")
        not_after = min(now + self.certificate_ttl, ca_not_after)
        if not_after <= now + timedelta(hours=1):
            raise FleetDenied("certificate_authority_expiring")
        serial = x509.random_serial_number()
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SmithOS"),
            x509.NameAttribute(NameOID.COMMON_NAME, device_id),
        ])
        san_uri = f"urn:smithos:device:{admin.tenant_id}:{device_id}"
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_certificate.subject)
            .public_key(public_key)
            .serial_number(serial)
            .not_valid_before(now - timedelta(minutes=2))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=None, decipher_only=None,
            ), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(san_uri)]), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                self.ca_certificate.public_key()
            ), critical=False)
        )
        signing_hash = None if isinstance(self.ca_private_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)) else hashes.SHA256()
        certificate = builder.sign(self.ca_private_key, signing_hash)
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        serial_hex = format(serial, "x")
        with self._connect() as db:
            if supersedes_serial is not None:
                old = db.execute("""SELECT 1 FROM device_certificates
                    WHERE serial_hex=? AND tenant_id=? AND device_id=? AND revoked_at IS NULL""",
                    (supersedes_serial, admin.tenant_id, device_id)).fetchone()
                if not old:
                    raise FleetDenied("certificate_to_rotate_not_found")
                db.execute("""UPDATE device_certificates SET revoked_at=?,
                    revocation_reason='superseded'
                    WHERE serial_hex=? AND tenant_id=? AND device_id=? AND revoked_at IS NULL""",
                    (_stamp(now), supersedes_serial, admin.tenant_id, device_id))
            db.execute("""INSERT INTO device_certificates
                VALUES (?,?,?,?,?,?,NULL,NULL)""",
                (serial_hex, admin.tenant_id, device_id, thumbprint,
                 _stamp(now), _stamp(not_after)))
        return {
            "certificate_pem": pem,
            "serial_number": serial_hex,
            "key_thumbprint": thumbprint,
            "not_after": _stamp(not_after),
            "issuer": self.ca_certificate.subject.rfc4514_string(),
            "supersedes_serial": supersedes_serial,
        }

    def revoke_device(self, admin: FleetAdminContext, fleet: DeviceFleetService,
                      device_id: str, *, reason: str = "cessation_of_operation") -> int:
        self._admin(admin)
        allowed_reasons = {
            "unspecified", "key_compromise", "ca_compromise", "affiliation_changed",
            "superseded", "cessation_of_operation",
        }
        if reason not in allowed_reasons:
            raise FleetInvalid("invalid_certificate_revocation_reason")
        with fleet._connect() as db:
            exists = db.execute(
                "SELECT 1 FROM fleet_devices WHERE device_id=? AND tenant_id=?",
                (device_id, admin.tenant_id),
            ).fetchone()
        if not exists:
            raise FleetDenied("device_not_found")
        now = _stamp(self.clock())
        with self._connect() as db:
            cursor = db.execute("""UPDATE device_certificates
                SET revoked_at=?,revocation_reason=?
                WHERE tenant_id=? AND device_id=? AND revoked_at IS NULL""",
                (now, reason, admin.tenant_id, device_id))
            return cursor.rowcount

    def verify_device_certificate(
        self, certificate_pem: bytes | str, fleet: DeviceFleetService
    ) -> DeviceAuthContext:
        if isinstance(certificate_pem, str):
            certificate_pem = certificate_pem.encode("ascii", errors="strict")
        if not isinstance(certificate_pem, bytes) or len(certificate_pem) > 16_384:
            raise FleetDenied("device_certificate_invalid")
        try:
            cert = x509.load_pem_x509_certificate(certificate_pem)
            now = self.clock().astimezone(timezone.utc)
            if cert.issuer != self.ca_certificate.subject:
                raise FleetDenied("device_certificate_issuer_invalid")
            if now < cert.not_valid_before_utc or now >= cert.not_valid_after_utc:
                raise FleetDenied("device_certificate_expired")
            if (now < self.ca_certificate.not_valid_before_utc
                    or now >= self.ca_certificate.not_valid_after_utc):
                raise FleetDenied("certificate_authority_outside_validity")
            issuer_key = self.ca_certificate.public_key()
            if isinstance(issuer_key, rsa.RSAPublicKey):
                issuer_key.verify(
                    cert.signature, cert.tbs_certificate_bytes,
                    padding.PKCS1v15(), cert.signature_hash_algorithm,
                )
            elif isinstance(issuer_key, ec.EllipticCurvePublicKey):
                issuer_key.verify(
                    cert.signature, cert.tbs_certificate_bytes,
                    ec.ECDSA(cert.signature_hash_algorithm),
                )
            elif isinstance(issuer_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                issuer_key.verify(cert.signature, cert.tbs_certificate_bytes)
            else:
                raise FleetDenied("unsupported_ca_signature_key")
        except FleetDenied:
            raise
        except Exception as exc:
            raise FleetDenied("device_certificate_invalid") from exc
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            uris = san.get_values_for_type(x509.UniformResourceIdentifier)
            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            if (ExtendedKeyUsageOID.CLIENT_AUTH not in eku or len(uris) != 1
                    or constraints.ca or not usage.digital_signature or usage.key_cert_sign):
                raise FleetDenied("device_certificate_profile_invalid")
            parts = uris[0].split(":", 4)
            if len(parts) != 5 or parts[:3] != ["urn", "smithos", "device"]:
                raise FleetDenied("device_certificate_identity_invalid")
            tenant_id, device_id = parts[3], parts[4]
            if cn != device_id:
                raise FleetDenied("device_certificate_identity_invalid")
            public_der = cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            thumbprint = hashlib.sha256(public_der).hexdigest()
            serial_hex = format(cert.serial_number, "x")
        except (x509.ExtensionNotFound, IndexError, ValueError, TypeError) as exc:
            raise FleetDenied("device_certificate_profile_invalid") from exc
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM device_certificates WHERE serial_hex=? AND tenant_id=? AND device_id=?",
                (serial_hex, tenant_id, device_id),
            ).fetchone()
        if not row or row["revoked_at"] is not None:
            raise FleetDenied("device_certificate_revoked_or_unknown")
        if not secrets.compare_digest(row["key_thumbprint"], thumbprint):
            raise FleetDenied("device_certificate_key_mismatch")
        with fleet._connect() as db:
            device = db.execute(
                "SELECT lifecycle_state,key_thumbprint FROM fleet_devices WHERE device_id=? AND tenant_id=?",
                (device_id, tenant_id),
            ).fetchone()
        if (not device or device["lifecycle_state"] != "active"
                or not secrets.compare_digest(device["key_thumbprint"], thumbprint)):
            raise FleetDenied("device_not_active")
        return DeviceAuthContext(device_id, tenant_id, thumbprint, True)
