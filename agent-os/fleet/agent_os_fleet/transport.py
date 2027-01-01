"""Strict HTTPS JSON transport for SmithOS enrollment clients."""
from __future__ import annotations

import http.client
import json
import re
import ssl
from urllib.parse import urlsplit


class EnrollmentTransportError(Exception):
    """Network or remote protocol failure; contains no request secrets."""


class HTTPSJSONTransport:
    """POST-only HTTPS transport with bounded JSON and no redirect handling."""

    def __init__(self, origin: str, *, timeout: float = 10.0,
                 maximum_request_bytes: int = 24 * 1024,
                 maximum_response_bytes: int = 32 * 1024,
                 ssl_context: ssl.SSLContext | None = None,
                 connection_factory=None):
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("an HTTPS origin without credentials, query or fragment is required")
        if parsed.path not in {"", "/"}:
            raise ValueError("origin must not contain a path")
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise ValueError("invalid HTTPS port") from exc
        if not 1 <= port <= 65535:
            raise ValueError("invalid HTTPS port")
        if not 0.1 <= timeout <= 60:
            raise ValueError("timeout must be between 0.1 and 60 seconds")
        if not 1024 <= maximum_request_bytes <= 256 * 1024:
            raise ValueError("invalid request size limit")
        if not 1024 <= maximum_response_bytes <= 256 * 1024:
            raise ValueError("invalid response size limit")
        context = ssl_context or ssl.create_default_context()
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise ValueError("TLS certificate and hostname verification are mandatory")
        self.hostname = parsed.hostname
        self.port = port
        self.timeout = timeout
        self.maximum_request_bytes = maximum_request_bytes
        self.maximum_response_bytes = maximum_response_bytes
        self.ssl_context = context
        self.connection_factory = connection_factory or http.client.HTTPSConnection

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
        return (isinstance(path, str) and path.startswith("/")
                and not path.startswith("//") and "?" not in path
                and "#" not in path and "\\" not in path
                and all(part not in {".", ".."} for part in path.split("/"))
                and bool(re.fullmatch(r"/[A-Za-z0-9/_-]{1,200}", path)))

    def post(self, path: str, payload: dict) -> dict:
        if not self._valid_path(path):
            raise ValueError("invalid relative API path")
        if not isinstance(payload, dict):
            raise ValueError("JSON object payload required")
        try:
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False,
                              allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ValueError("payload is not valid JSON") from exc
        if not 1 <= len(body) <= self.maximum_request_bytes:
            raise ValueError("request exceeds configured size limit")
        connection = None
        try:
            connection = self.connection_factory(
                self.hostname, self.port, timeout=self.timeout,
                context=self.ssl_context,
            )
            connection.request("POST", path, body=body, headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Content-Length": str(len(body)),
                "Cache-Control": "no-store",
                "Connection": "close",
            })
            response = connection.getresponse()
            if response.status not in {200, 201}:
                raise EnrollmentTransportError("enrollment_endpoint_rejected_request")
            content_type = response.getheader("Content-Type", "")
            if not content_type.lower().split(";", 1)[0].strip() == "application/json":
                raise EnrollmentTransportError("enrollment_endpoint_returned_invalid_content_type")
            length = response.getheader("Content-Length")
            if length is not None:
                if not re.fullmatch(r"[0-9]{1,9}", length):
                    raise EnrollmentTransportError("enrollment_response_length_invalid")
                if int(length) > self.maximum_response_bytes:
                    raise EnrollmentTransportError("enrollment_response_too_large")
            raw = response.read(self.maximum_response_bytes + 1)
            if not 1 <= len(raw) <= self.maximum_response_bytes:
                raise EnrollmentTransportError("enrollment_response_size_invalid")
            try:
                value = json.loads(raw.decode("utf-8"), object_pairs_hook=self._unique_object)
            except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
                raise EnrollmentTransportError("enrollment_response_invalid_json") from exc
            if not isinstance(value, dict):
                raise EnrollmentTransportError("enrollment_response_object_required")
            return value
        except EnrollmentTransportError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise EnrollmentTransportError("enrollment_transport_failed") from exc
        finally:
            if connection is not None:
                connection.close()
