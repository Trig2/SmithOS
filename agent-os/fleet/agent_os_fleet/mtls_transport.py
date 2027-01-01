"""Mutual-TLS JSON transport using an opaque PKCS#11 private key.

OpenSSL s_client performs TLS with the key URI; the private key is never
exported to a filesystem path. The HTTP layer is deliberately POST-only and
accepts only bounded Content-Length JSON responses.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from urllib.parse import quote, urlsplit


class MTLSJSONTransportError(Exception):
    """Safe transport/protocol failure without credential details."""


class OpenSSLMTLSJSONTransport:
    """One-request mTLS client; each invocation creates a fresh TLS session."""
    def __init__(self, origin: str, *, openssl: Path, provider_path: Path,
                 openssl_config: Path, key_uri: str, pin_path: Path,
                 certificate_path: Path, trusted_ca_file: Path,
                 timeout: float = 15.0, maximum_request_bytes: int = 24 * 1024,
                 maximum_response_bytes: int = 32 * 1024, runner=subprocess.run):
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in {"", "/"}):
            raise ValueError("a credential-free HTTPS origin is required")
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise ValueError("invalid HTTPS port") from exc
        if not 1 <= port <= 65535 or not 0.1 <= timeout <= 60:
            raise ValueError("invalid TLS transport limits")
        if not re.fullmatch(
            r"pkcs11:(?:token|slot-id|manufacturer|serial|model|object|id|type)="
            r"[A-Za-z0-9%._~-]+(?:;(?:token|slot-id|manufacturer|serial|model|object|id|type)="
            r"[A-Za-z0-9%._~-]+)*", key_uri
        ):
            raise ValueError("invalid PKCS#11 key URI")
        for path in (openssl, provider_path, openssl_config, certificate_path, trusted_ca_file):
            if path.is_symlink() or not path.exists():
                raise ValueError("TLS component unavailable or symlinked")
        if not openssl.is_file() or not provider_path.is_dir():
            raise ValueError("OpenSSL provider configuration invalid")
        if not openssl_config.is_file() or not certificate_path.is_file() or not trusted_ca_file.is_file():
            raise ValueError("TLS certificate configuration invalid")
        pin_parent = pin_path.parent.resolve(strict=True)
        pin_info = pin_path.stat()
        if (pin_path.is_symlink() or pin_parent != pin_path.parent.absolute()
                or not pin_path.is_file() or pin_info.st_mode & 0o077
                or pin_info.st_size < 1 or pin_info.st_size > 1024):
            raise ValueError("PKCS#11 credential permissions invalid")
        if not 1024 <= maximum_request_bytes <= 256 * 1024:
            raise ValueError("invalid request size limit")
        if not 1024 <= maximum_response_bytes <= 256 * 1024:
            raise ValueError("invalid response size limit")
        self.hostname, self.port = parsed.hostname, port
        self.openssl, self.provider_path = openssl, provider_path
        self.openssl_config, self.key_uri = openssl_config, key_uri
        self.pin_path, self.certificate_path = pin_path, certificate_path
        self.trusted_ca_file, self.timeout = trusted_ca_file, timeout
        self.maximum_request_bytes = maximum_request_bytes
        self.maximum_response_bytes = maximum_response_bytes
        self.runner = runner

    @staticmethod
    def _unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    @staticmethod
    def _valid_path(path: str) -> bool:
        return (isinstance(path, str) and bool(re.fullmatch(r"/[A-Za-z0-9/_-]{1,200}", path))
                and not path.startswith("//")
                and all(part not in {".", ".."} for part in path.split("/")))


    def get_bytes(self, path: str, *, maximum_bytes: int = 1024 * 1024,
                  content_type: str = "application/x-pem-file") -> bytes:
        """GET a bounded binary response over the same verified PKCS#11 mTLS channel."""
        if not self._valid_path(path) or not 1 <= maximum_bytes <= 1024 * 1024:
            raise ValueError("invalid binary API request")
        if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", content_type):
            raise ValueError("invalid expected content type")
        host_header = self.hostname if self.port == 443 else f"{self.hostname}:{self.port}"
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n"
            f"Accept: {content_type}\r\nCache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        uri = self.key_uri + ";pin-source=" + quote(self.pin_path.as_uri(), safe="/:")
        argv = [
            str(self.openssl), "s_client",
            "-connect", f"{self.hostname}:{self.port}",
            "-servername", self.hostname,
            "-verify", "8", "-verify_return_error", "-verify_hostname", self.hostname,
            "-CAfile", str(self.trusted_ca_file),
            "-cert", str(self.certificate_path), "-key", uri,
            "-provider-path", str(self.provider_path),
            "-provider", "default", "-provider", "pkcs11",
            "-quiet", "-ignore_unexpected_eof",
        ]
        env = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty",
               "OPENSSL_CONF": str(self.openssl_config), "LANG": "C"}
        try:
            result = self.runner(argv, input=request, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, env=env,
                                 timeout=self.timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise MTLSJSONTransportError("mtls_transport_failed") from exc
        raw = result.stdout
        if result.returncode != 0 or not isinstance(raw, bytes):
            raise MTLSJSONTransportError("mtls_transport_failed")
        if len(raw) > maximum_bytes + 8192:
            raise MTLSJSONTransportError("mtls_response_too_large")
        head, separator, body = raw.partition(b"\r\n\r\n")
        if not separator:
            raise MTLSJSONTransportError("mtls_http_response_invalid")
        try:
            lines = head.decode("iso-8859-1").split("\r\n")
            status = re.fullmatch(r"HTTP/1\.[01] ([0-9]{3})(?: .*)?", lines[0])
            if not status or int(status.group(1)) != 200:
                raise ValueError("status")
            headers = {}
            for line in lines[1:]:
                name, sep, value = line.partition(":")
                key = name.strip().lower()
                if not sep or not re.fullmatch(r"[a-z0-9-]+", key) or key in headers:
                    raise ValueError("header")
                headers[key] = value.strip()
            if headers.get("content-type", "").lower().split(";", 1)[0].strip() != content_type:
                raise ValueError("content type")
            if "transfer-encoding" in headers:
                raise ValueError("transfer encoding")
            length = headers.get("content-length")
            if length is None or not re.fullmatch(r"[0-9]{1,9}", length):
                raise ValueError("content length")
            if int(length) != len(body) or not 1 <= len(body) <= maximum_bytes:
                raise ValueError("body length")
            return body
        except (ValueError, UnicodeError) as exc:
            raise MTLSJSONTransportError("mtls_http_response_invalid") from exc

    def get_json(self, path: str) -> dict:
        """GET a bounded JSON object over the verified mTLS channel."""
        raw = self.get_bytes(path, maximum_bytes=self.maximum_response_bytes,
                             content_type="application/json")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=self._unique_object)
            if not isinstance(value, dict):
                raise ValueError("JSON object required")
            return value
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise MTLSJSONTransportError("mtls_http_response_invalid") from exc

    def post(self, path: str, payload: dict) -> dict:
        if not self._valid_path(path) or not isinstance(payload, dict):
            raise ValueError("invalid API request")
        try:
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False,
                              allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ValueError("payload is not valid JSON") from exc
        if not 1 <= len(body) <= self.maximum_request_bytes:
            raise ValueError("request exceeds configured size limit")
        host_header = self.hostname if self.port == 443 else f"{self.hostname}:{self.port}"
        request = (
            f"POST {path} HTTP/1.1\r\nHost: {host_header}\r\n"
            f"Content-Type: application/json\r\nAccept: application/json\r\n"
            f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        uri = self.key_uri + ";pin-source=" + quote(self.pin_path.as_uri(), safe="/:")
        argv = [
            str(self.openssl), "s_client",
            "-connect", f"{self.hostname}:{self.port}",
            "-servername", self.hostname,
            "-verify", "8", "-verify_return_error", "-verify_hostname", self.hostname,
            "-CAfile", str(self.trusted_ca_file),
            "-cert", str(self.certificate_path), "-key", uri,
            "-provider-path", str(self.provider_path),
            "-provider", "default", "-provider", "pkcs11",
            "-quiet", "-ignore_unexpected_eof",
        ]
        env = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty",
               "OPENSSL_CONF": str(self.openssl_config), "LANG": "C"}
        try:
            result = self.runner(argv, input=request, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, env=env,
                                 timeout=self.timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise MTLSJSONTransportError("mtls_transport_failed") from exc
        raw = result.stdout
        if result.returncode != 0 or not isinstance(raw, bytes):
            raise MTLSJSONTransportError("mtls_transport_failed")
        if len(raw) > self.maximum_response_bytes + 8192:
            raise MTLSJSONTransportError("mtls_response_too_large")
        head, separator, response_body = raw.partition(b"\r\n\r\n")
        if not separator:
            raise MTLSJSONTransportError("mtls_http_response_invalid")
        try:
            lines = head.decode("iso-8859-1").split("\r\n")
            status = re.fullmatch(r"HTTP/1\.[01] ([0-9]{3})(?: .*)?", lines[0])
            if not status:
                raise ValueError("status")
            headers = {}
            for line in lines[1:]:
                name, sep, value = line.partition(":")
                key = name.strip().lower()
                if not sep or not re.fullmatch(r"[a-z0-9-]+", key) or key in headers:
                    raise ValueError("header")
                headers[key] = value.strip()
            if int(status.group(1)) not in {200, 201}:
                raise ValueError("status")
            if headers.get("content-type", "").lower().split(";", 1)[0].strip() != "application/json":
                raise ValueError("content type")
            if "transfer-encoding" in headers:
                raise ValueError("transfer encoding")
            length = headers.get("content-length")
            if length is None or not re.fullmatch(r"[0-9]{1,9}", length):
                raise ValueError("content length")
            if int(length) != len(response_body) or not 1 <= len(response_body) <= self.maximum_response_bytes:
                raise ValueError("body length")
            value = json.loads(response_body.decode("utf-8"), object_pairs_hook=self._unique_object)
            if not isinstance(value, dict):
                raise ValueError("json object")
            return value
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise MTLSJSONTransportError("mtls_http_response_invalid") from exc
