"""OpenSSL 3 / PKCS#11 device key provider.

The private key must already exist in a TPM-backed PKCS#11 token. This
provider only addresses it by PKCS#11 URI; it never imports or exports key
material. Token provisioning and TPM policy are administrator-controlled.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import serialization

CONFIG_PATH = Path("/etc/smithos-device-agent/pkcs11.json")
CREDENTIAL_NAME = "pkcs11-pin"
MAX_OUTPUT = 65536
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")
_URI = re.compile(r"pkcs11:(?:token|slot-id|manufacturer|serial|model|object|id|type)=[A-Za-z0-9%._~-]+(?:;(?:token|slot-id|manufacturer|serial|model|object|id|type)=[A-Za-z0-9%._~-]+)*")


class PKCS11ProviderError(Exception):
    """Safe PKCS#11 provider error."""


def _root_file(path: Path, maximum: int) -> bytes:
    try:
        resolved = path.resolve(strict=True)
        if path.absolute() != resolved:
            raise PKCS11ProviderError("trusted_file_symlink")
        for parent in (resolved.parent, *resolved.parents):
            info = parent.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise PKCS11ProviderError("trusted_parent_permissions")
        info = resolved.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PKCS11ProviderError("trusted_file_permissions")
        if not 1 <= info.st_size <= maximum:
            raise PKCS11ProviderError("trusted_file_size")
        return resolved.read_bytes()
    except OSError as exc:
        raise PKCS11ProviderError("trusted_file_unavailable") from exc


def _public_thumbprint(public_key) -> str:
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


class PKCS11DeviceKeyProvider:
    """DeviceKeyProvider implementation backed by an OpenSSL PKCS#11 provider."""

    def __init__(self, *, openssl: Path, provider_path: Path,
                 openssl_config: Path, key_uri: str, certificate_path: Path,
                 pin_path: Path, runner=subprocess.run):
        self.openssl = openssl
        self.provider_path = provider_path
        self.openssl_config = openssl_config
        self.key_uri = key_uri
        self.certificate_path = certificate_path
        self.pin_path = pin_path
        self._runner = runner
        self._validate_paths()

    def _validate_paths(self):
        for path in (self.openssl, self.provider_path, self.openssl_config):
            try:
                resolved = path.resolve(strict=True)
                info = resolved.stat()
            except OSError as exc:
                raise PKCS11ProviderError("openssl_component_unavailable") from exc
            if path.absolute() != resolved or info.st_uid != 0 or info.st_mode & 0o022:
                raise PKCS11ProviderError("openssl_component_not_trusted")
        if not self.openssl.is_file() or not os.access(self.openssl, os.X_OK):
            raise PKCS11ProviderError("openssl_binary_invalid")
        if not self.provider_path.is_dir() or not self.openssl_config.is_file():
            raise PKCS11ProviderError("openssl_provider_configuration_invalid")
        if not _URI.fullmatch(self.key_uri) or "pin-source" in self.key_uri or "pin-value" in self.key_uri:
            raise PKCS11ProviderError("pkcs11_uri_invalid")
        try:
            pin_parent = self.pin_path.parent.resolve(strict=True)
            if self.pin_path.parent.absolute() != pin_parent:
                raise PKCS11ProviderError("pkcs11_credential_directory_symlink")
            parent_info = pin_parent.stat()
            if (not stat.S_ISDIR(parent_info.st_mode)
                    or parent_info.st_uid != os.geteuid()
                    or parent_info.st_mode & 0o077):
                raise PKCS11ProviderError("pkcs11_credential_directory_permissions")
            if self.pin_path.is_symlink():
                raise PKCS11ProviderError("pkcs11_credential_symlink")
            pin = self.pin_path.stat()
        except OSError as exc:
            raise PKCS11ProviderError("pkcs11_credential_unavailable") from exc
        if (not stat.S_ISREG(pin.st_mode) or pin.st_uid != os.geteuid()
                or pin.st_mode & 0o077 or not 1 <= pin.st_size <= 1024):
            raise PKCS11ProviderError("pkcs11_credential_permissions_invalid")
        state_dir = self.certificate_path.parent
        try:
            state = state_dir.stat()
        except OSError as exc:
            raise PKCS11ProviderError("certificate_state_directory_unavailable") from exc
        if (not stat.S_ISDIR(state.st_mode) or state.st_uid != os.geteuid()
                or state.st_mode & 0o077):
            raise PKCS11ProviderError("certificate_state_directory_not_private")
        if self.certificate_path.is_symlink():
            raise PKCS11ProviderError("certificate_path_symlink")
        if self.certificate_path.exists():
            cert_info = self.certificate_path.stat()
            if (not stat.S_ISREG(cert_info.st_mode)
                    or cert_info.st_uid != os.geteuid()
                    or cert_info.st_mode & 0o077):
                raise PKCS11ProviderError("certificate_file_permissions_invalid")

    def _uri(self) -> str:
        # RFC 7512 pin-source references the systemd credential file. The PIN
        # itself is never included in argv or environment.
        return self.key_uri + ";pin-source=" + quote(self.pin_path.as_uri(), safe="/:")

    def _run(self, command: list[str], *, data: bytes | None = None,
             maximum: int = MAX_OUTPUT) -> bytes:
        # OpenSSL subcommands parse provider options after the command name.
        # Placing them before "req" makes OpenSSL interpret -provider-path as
        # an unknown command on supported distro builds.
        argv = [
            str(self.openssl), command[0],
            "-provider-path", str(self.provider_path),
            "-provider", "default", "-provider", "pkcs11", *command[1:],
        ]
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/var/empty",
            "OPENSSL_CONF": str(self.openssl_config),
            "LANG": "C",
        }
        try:
            result = self._runner(
                argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=env, timeout=20, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PKCS11ProviderError("pkcs11_operation_failed") from exc
        if result.returncode != 0 or len(result.stdout) > maximum:
            raise PKCS11ProviderError("pkcs11_operation_failed")
        return result.stdout

    def _public_key(self):
        der = self._run([
            "pkey", "-in", self._uri(), "-pubout", "-outform", "DER",
        ], maximum=16384)
        try:
            return serialization.load_der_public_key(der)
        except ValueError as exc:
            raise PKCS11ProviderError("pkcs11_public_key_invalid") from exc

    def create_csr(self, *, device_label: str) -> str:
        if not isinstance(device_label, str) or not _LABEL.fullmatch(device_label):
            raise PKCS11ProviderError("device_label_invalid")
        # Use a private temporary directory for the public CSR only. The
        # private key remains a PKCS#11 object and is never written here.
        try:
            with tempfile.TemporaryDirectory(prefix="smithos-csr-") as directory:
                output = Path(directory) / "request.pem"
                self._run([
                    "req", "-new", "-key", self._uri(),
                    "-subj", "/CN=SmithOS Device " + device_label,
                    "-out", str(output), "-outform", "PEM",
                ], maximum=1)
                pem = output.read_bytes()
        except (OSError, ValueError) as exc:
            raise PKCS11ProviderError("pkcs11_csr_failed") from exc
        if not 64 <= len(pem) <= 16384:
            raise PKCS11ProviderError("pkcs11_csr_invalid_size")
        try:
            csr = x509.load_pem_x509_csr(pem)
            if not csr.is_signature_valid:
                raise ValueError("invalid CSR signature")
            if _public_thumbprint(csr.public_key()) != self.public_key_thumbprint():
                raise ValueError("CSR public key mismatch")
        except ValueError as exc:
            raise PKCS11ProviderError("pkcs11_csr_invalid") from exc
        return pem.decode("ascii")

    def sign(self, message: bytes) -> bytes:
        if not isinstance(message, bytes) or not 1 <= len(message) <= 4096:
            raise PKCS11ProviderError("signing_input_invalid")
        signature = self._run(["dgst", "-sha256", "-sign", self._uri()],
                              data=message, maximum=2048)
        if not 64 <= len(signature) <= 1024:
            raise PKCS11ProviderError("pkcs11_signature_invalid")
        return signature

    def public_key_thumbprint(self) -> str:
        return _public_thumbprint(self._public_key())

    def install_certificate(self, certificate_pem: str) -> None:
        if not isinstance(certificate_pem, str) or not 1 <= len(certificate_pem) <= 32768:
            raise PKCS11ProviderError("certificate_size_invalid")
        try:
            if self.certificate_path.is_symlink():
                raise PKCS11ProviderError("certificate_path_symlink")
            state = self.certificate_path.parent.stat()
            if (not stat.S_ISDIR(state.st_mode) or state.st_uid != os.geteuid()
                    or state.st_mode & 0o077):
                raise PKCS11ProviderError("certificate_state_directory_not_private")
            certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
            if _public_thumbprint(certificate.public_key()) != self.public_key_thumbprint():
                raise ValueError("certificate key mismatch")
            # Validate the exact certificate payload before atomic replacement.
            encoded = certificate.public_bytes(serialization.Encoding.PEM)
            temporary = self.certificate_path.with_name(
                self.certificate_path.name + ".new"
            )
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.certificate_path)
                directory_fd = os.open(self.certificate_path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            finally:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
        except (ValueError, UnicodeError, OSError) as exc:
            raise PKCS11ProviderError("certificate_install_failed") from exc

    def create_mtls_transport(self, origin: str, *, trusted_ca_file: Path,
                              timeout: float = 15.0):
        """Create a transport that uses this token key for client TLS auth."""
        from agent_os_fleet.mtls_transport import OpenSSLMTLSJSONTransport
        return OpenSSLMTLSJSONTransport(
            origin, openssl=self.openssl, provider_path=self.provider_path,
            openssl_config=self.openssl_config, key_uri=self.key_uri,
            pin_path=self.pin_path, certificate_path=self.certificate_path,
            trusted_ca_file=trusted_ca_file, timeout=timeout,
        )

    def certificate_pem(self) -> str | None:
        if not self.certificate_path.exists():
            return None
        if self.certificate_path.is_symlink():
            raise PKCS11ProviderError("certificate_path_symlink")
        try:
            info = self.certificate_path.stat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size > 32768):
                raise PKCS11ProviderError("certificate_file_permissions_invalid")
            pem = self.certificate_path.read_text(encoding="ascii")
            certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
            if _public_thumbprint(certificate.public_key()) != self.public_key_thumbprint():
                raise PKCS11ProviderError("installed_certificate_key_mismatch")
            return pem
        except (OSError, ValueError, UnicodeError) as exc:
            raise PKCS11ProviderError("installed_certificate_invalid") from exc


def create_provider():
    """Factory loaded by the Linux agent service's allowlisted plugin loader."""
    try:
        raw = _root_file(CONFIG_PATH, 8192)
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate_json_key")
                result[key] = value
            return result
        config = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        expected = {"openssl", "provider_path", "openssl_config",
                    "key_uri", "certificate_path"}
        if not isinstance(config, dict) or set(config) != expected:
            raise ValueError("provider config fields invalid")
        if any(not isinstance(config[key], str) or not config[key]
               for key in expected):
            raise ValueError("provider config values invalid")
        credentials = os.environ.get("CREDENTIALS_DIRECTORY")
        if not credentials:
            raise ValueError("systemd credential directory required")
        return PKCS11DeviceKeyProvider(
            openssl=Path(config["openssl"]),
            provider_path=Path(config["provider_path"]),
            openssl_config=Path(config["openssl_config"]),
            key_uri=config["key_uri"],
            certificate_path=Path(config["certificate_path"]),
            pin_path=Path(credentials) / "pkcs11-pin",
        )
    except Exception as exc:
        raise PKCS11ProviderError("pkcs11_provider_configuration_invalid") from exc
