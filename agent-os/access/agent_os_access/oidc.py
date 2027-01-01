"""Provider-independent OIDC Authorization Code + PKCE integration.

This module validates ID tokens for a trusted server-side relying party. It is
not an authorization engine and does not make IdP roles into SmithOS privileges.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import base64
import hashlib
import json
import secrets
import time
from typing import Callable
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import jwt


class OIDCError(Exception):
    """OIDC protocol, configuration, or token validation failure."""


@dataclass(frozen=True)
class OIDCConfig:
    issuer: str
    client_id: str
    redirect_uri: str
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    allowed_algorithms: tuple[str, ...] = ("RS256",)
    client_secret: str | None = None
    timeout_seconds: float = 5.0
    clock_skew_seconds: int = 60

    def __post_init__(self):
        for name, value in (("issuer", self.issuer), ("redirect_uri", self.redirect_uri)):
            if not value.startswith("https://"):
                raise ValueError(f"{name} must use HTTPS")
        if not self.client_id or not self.scopes or "openid" not in self.scopes:
            raise ValueError("client_id and the openid scope are required")
        if not self.allowed_algorithms or any(a not in {"RS256", "ES256", "PS256"} for a in self.allowed_algorithms):
            raise ValueError("unsupported or unsafe signing algorithm configuration")
        if not 0 <= self.clock_skew_seconds <= 300:
            raise ValueError("clock skew must be between 0 and 300 seconds")


@dataclass(frozen=True)
class LoginTransaction:
    state: str
    nonce: str
    code_verifier: str
    created_at: int


@dataclass(frozen=True)
class HumanIdentity:
    issuer: str
    subject: str
    principal_id: str
    tenant_id: str
    authenticated_at: int
    claims: dict


HttpGet = Callable[[str, float], dict]
HttpPost = Callable[[str, dict, float], dict]
TenantResolver = Callable[[dict], str]


def _http_get_json(url: str, timeout: float) -> dict:
    request = Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise OIDCError("provider_metadata_unavailable")
            raw = response.read(1024 * 1024 + 1)
    except (OSError, URLError) as exc:
        raise OIDCError("provider_metadata_unavailable") from exc
    if len(raw) > 1024 * 1024:
        raise OIDCError("provider_metadata_too_large")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OIDCError("provider_metadata_invalid") from exc
    if not isinstance(value, dict):
        raise OIDCError("provider_metadata_invalid")
    return value


def _http_post_json(url: str, form: dict, timeout: float) -> dict:
    from urllib.parse import urlencode
    request = Request(
        url,
        data=urlencode(form).encode("ascii"),
        headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read(1024 * 1024 + 1)
    except (OSError, URLError) as exc:
        raise OIDCError("token_exchange_failed") from exc
    if len(raw) > 1024 * 1024:
        raise OIDCError("token_response_too_large")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OIDCError("token_response_invalid") from exc
    if not isinstance(value, dict):
        raise OIDCError("token_response_invalid")
    return value


class OIDCClient:
    """OIDC client for a single configured issuer and relying-party client."""

    def __init__(
        self,
        config: OIDCConfig,
        tenant_resolver: TenantResolver,
        *,
        get_json: HttpGet = _http_get_json,
        post_json: HttpPost = _http_post_json,
        clock: Callable[[], float] = time.time,
    ):
        if not callable(tenant_resolver):
            raise ValueError("a trusted server-side tenant_resolver is required")
        self.config = config
        self.tenant_resolver = tenant_resolver
        self.get_json = get_json
        self.post_json = post_json
        self.clock = clock
        self._metadata: dict | None = None
        self._jwks: dict | None = None

    def _provider_metadata(self) -> dict:
        if self._metadata is None:
            issuer = self.config.issuer.rstrip("/")
            metadata = self.get_json(
                issuer + "/.well-known/openid-configuration",
                self.config.timeout_seconds,
            )
            if metadata.get("issuer", "").rstrip("/") != issuer:
                raise OIDCError("issuer_metadata_mismatch")
            for endpoint in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                value = metadata.get(endpoint)
                if not isinstance(value, str) or not value.startswith("https://"):
                    raise OIDCError("insecure_or_missing_provider_endpoint")
            methods = metadata.get("response_types_supported", [])
            if "code" not in methods:
                raise OIDCError("authorization_code_not_supported")
            self._metadata = metadata
        return self._metadata

    def begin_login(self) -> tuple[LoginTransaction, str]:
        metadata = self._provider_metadata()
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        transaction = LoginTransaction(
            state=secrets.token_urlsafe(32),
            nonce=secrets.token_urlsafe(32),
            code_verifier=verifier,
            created_at=int(self.clock()),
        )
        params = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "scope": " ".join(self.config.scopes),
            "state": transaction.state,
            "nonce": transaction.nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        return transaction, metadata["authorization_endpoint"] + "?" + urlencode(params)

    def complete_login(self, *, code: str, returned_state: str, transaction: LoginTransaction) -> HumanIdentity:
        now = int(self.clock())
        if not isinstance(code, str) or not code or len(code) > 4096:
            raise OIDCError("invalid_authorization_code")
        if not isinstance(returned_state, str) or not secrets.compare_digest(returned_state, transaction.state):
            raise OIDCError("state_mismatch")
        if now < transaction.created_at or now - transaction.created_at > 600:
            raise OIDCError("login_transaction_expired")
        if len(transaction.code_verifier) < 43 or len(transaction.code_verifier) > 128:
            raise OIDCError("invalid_pkce_verifier")
        metadata = self._provider_metadata()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.config.redirect_uri,
            "client_id": self.config.client_id,
            "code_verifier": transaction.code_verifier,
        }
        if self.config.client_secret:
            form["client_secret"] = self.config.client_secret
        tokens = self.post_json(metadata["token_endpoint"], form, self.config.timeout_seconds)
        id_token = tokens.get("id_token")
        if not isinstance(id_token, str) or len(id_token) > 64 * 1024:
            raise OIDCError("id_token_missing_or_invalid")
        claims = self._validate_id_token(id_token, transaction.nonce)
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 255:
            raise OIDCError("invalid_subject")
        tenant = self.tenant_resolver(claims)
        if not isinstance(tenant, str) or not tenant or len(tenant) > 128:
            raise OIDCError("tenant_mapping_failed")
        return HumanIdentity(
            issuer=self.config.issuer.rstrip("/"),
            subject=subject,
            principal_id=self.config.issuer.rstrip("/") + "|" + subject,
            tenant_id=tenant,
            authenticated_at=int(claims.get("auth_time", claims.get("iat", now))),
            claims=claims,
        )

    def _validate_id_token(self, token: str, expected_nonce: str) -> dict:
        metadata = self._provider_metadata()
        if self._jwks is None:
            self._jwks = self.get_json(metadata["jwks_uri"], self.config.timeout_seconds)
        try:
            header = jwt.get_unverified_header(token)
            algorithm = header.get("alg")
            kid = header.get("kid")
            if algorithm not in self.config.allowed_algorithms or not isinstance(kid, str):
                raise OIDCError("untrusted_signing_header")
            candidates = [
                item for item in self._jwks.get("keys", [])
                if isinstance(item, dict) and item.get("kid") == kid and item.get("use", "sig") == "sig"
            ]
            if len(candidates) != 1:
                raise OIDCError("signing_key_not_found_or_ambiguous")
            if candidates[0].get("alg") not in (None, algorithm):
                raise OIDCError("signing_key_algorithm_mismatch")
            key = jwt.PyJWK.from_dict(candidates[0], algorithm=algorithm).key
            claims = jwt.decode(
                token,
                key=key,
                algorithms=list(self.config.allowed_algorithms),
                issuer=self.config.issuer.rstrip("/"),
                audience=self.config.client_id,
                leeway=self.config.clock_skew_seconds,
                options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]},
            )
        except OIDCError:
            raise
        except jwt.PyJWTError as exc:
            raise OIDCError("id_token_validation_failed") from exc
        if not secrets.compare_digest(str(claims.get("nonce", "")), expected_nonce):
            raise OIDCError("nonce_mismatch")
        audiences = claims.get("aud")
        if isinstance(audiences, list) and len(audiences) > 1 and claims.get("azp") != self.config.client_id:
            raise OIDCError("authorized_party_mismatch")
        if claims.get("iat", 0) > int(self.clock()) + self.config.clock_skew_seconds:
            raise OIDCError("issued_in_future")
        return claims
