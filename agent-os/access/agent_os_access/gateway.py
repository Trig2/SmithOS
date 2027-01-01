"""Minimal WSGI browser BFF for SmithOS OIDC and opaque sessions.

Terminate TLS at a trusted reverse proxy. This application emits secure cookies,
uses a fixed callback path and redirect target, and never returns provider tokens.
"""
from __future__ import annotations

from http import cookies
from http import HTTPStatus
from urllib.parse import parse_qs
import hashlib
import json
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time
from typing import Callable

from cryptography.fernet import Fernet, InvalidToken

from .oidc import OIDCError, OIDCClient, LoginTransaction
from .sessions import SessionError, SessionService


LOGIN_COOKIE = "__Host-smithos_login"
SESSION_COOKIE = "__Host-smithos_session"
CSRF_COOKIE = "__Host-smithos_csrf"
CALLBACK_PATH = "/auth/callback"


class GatewayError(Exception):
    """Gateway configuration or transaction failure."""


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


class OIDCTransactionStore:
    """One-time encrypted OIDC transaction storage bound to a browser cookie."""

    def __init__(
        self,
        database: str | Path,
        encryption_key: bytes,
        *,
        ttl_seconds: int = 600,
        clock: Callable[[], float] = time.time,
    ):
        if not 60 <= ttl_seconds <= 600:
            raise ValueError("OIDC transaction TTL must be between 60 and 600 seconds")
        try:
            self.fernet = Fernet(encryption_key)
        except (TypeError, ValueError) as exc:
            raise GatewayError("invalid_transaction_encryption_key") from exc
        self.database = str(database)
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        path = Path(self.database)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise GatewayError("transaction_directory_must_be_private_and_owned")
        if path.is_symlink():
            raise GatewayError("transaction_database_must_not_be_symlink")
        existed = path.exists()
        if existed:
            current = path.stat()
            if not stat.S_ISREG(current.st_mode) or current.st_uid != os.geteuid() or current.st_mode & 0o077:
                raise GatewayError("transaction_database_must_be_private_and_owned")
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS oidc_transactions (
                    state_hash TEXT PRIMARY KEY,
                    browser_hash TEXT NOT NULL,
                    encrypted_payload BLOB NOT NULL,
                    expires_at INTEGER NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_oidc_transactions_expiry ON oidc_transactions(expires_at)")
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=5.0, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def put(self, transaction: LoginTransaction, browser_binding: str) -> None:
        if not isinstance(transaction, LoginTransaction):
            raise GatewayError("invalid_login_transaction")
        if not browser_binding or len(browser_binding) < 32:
            raise GatewayError("invalid_browser_binding")
        payload = json.dumps({
            "state": transaction.state,
            "nonce": transaction.nonce,
            "code_verifier": transaction.code_verifier,
            "created_at": transaction.created_at,
        }, separators=(",", ":")).encode("utf-8")
        encrypted = self.fernet.encrypt(payload)
        now = int(self.clock())
        with self._connect() as db:
            db.execute("DELETE FROM oidc_transactions WHERE expires_at <= ?", (now,))
            db.execute(
                "INSERT INTO oidc_transactions(state_hash, browser_hash, encrypted_payload, expires_at) VALUES (?, ?, ?, ?)",
                (_hash(transaction.state), _hash(browser_binding), encrypted, now + self.ttl_seconds),
            )

    def consume(self, state: str, browser_binding: str) -> LoginTransaction:
        if not isinstance(state, str) or not 32 <= len(state) <= 128:
            raise GatewayError("invalid_login_transaction")
        if not isinstance(browser_binding, str) or not 32 <= len(browser_binding) <= 128:
            raise GatewayError("invalid_login_transaction")
        now = int(self.clock())
        with self._connect() as db:
            row = db.execute(
                "SELECT browser_hash, encrypted_payload, expires_at FROM oidc_transactions WHERE state_hash = ?",
                (_hash(state),),
            ).fetchone()
            if row is None or row["expires_at"] <= now:
                if row is not None:
                    db.execute("DELETE FROM oidc_transactions WHERE state_hash = ?", (_hash(state),))
                raise GatewayError("invalid_login_transaction")
            if not secrets.compare_digest(row["browser_hash"], _hash(browser_binding)):
                raise GatewayError("invalid_login_transaction")
            # Delete before decrypt/validation: every callback attempt consumes the state.
            db.execute("DELETE FROM oidc_transactions WHERE state_hash = ?", (_hash(state),))
        try:
            payload = json.loads(self.fernet.decrypt(row["encrypted_payload"], ttl=self.ttl_seconds))
            transaction = LoginTransaction(**payload)
        except (InvalidToken, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise GatewayError("invalid_login_transaction") from exc
        if transaction.state != state or now < transaction.created_at or now - transaction.created_at > self.ttl_seconds:
            raise GatewayError("invalid_login_transaction")
        return transaction


class IdentityGateway:
    """WSGI BFF for browser login, session inspection, rotation and logout."""

    def __init__(
        self,
        oidc_client: OIDCClient,
        sessions: SessionService,
        transactions: OIDCTransactionStore,
        *,
        public_origin: str,
        post_login_path: str = "/",
    ):
        if not isinstance(public_origin, str) or not public_origin.startswith("https://") or public_origin.endswith("/"):
            raise ValueError("public_origin must be an HTTPS origin without a trailing slash")
        if not post_login_path.startswith("/") or post_login_path.startswith("//") or "\r" in post_login_path or "\n" in post_login_path:
            raise ValueError("post_login_path must be a safe absolute path")
        self.oidc = oidc_client
        self.sessions = sessions
        self.transactions = transactions
        self.public_origin = public_origin
        self.post_login_path = post_login_path

    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "")
        path = environ.get("PATH_INFO", "")
        try:
            if method == "GET" and path == "/healthz":
                return self._respond(start_response, HTTPStatus.OK, {"status": "ok"})
            if method == "GET" and path == "/auth/login":
                return self._login(start_response)
            if method == "GET" and path == CALLBACK_PATH:
                return self._callback(environ, start_response)
            if method == "GET" and path == "/auth/session":
                return self._session(environ, start_response)
            if method == "POST" and path == "/auth/rotate":
                return self._rotate(environ, start_response)
            if method == "POST" and path == "/auth/logout":
                return self._logout(environ, start_response)
            return self._respond(start_response, HTTPStatus.NOT_FOUND, {"error": "not_found"})
        except (GatewayError, OIDCError, SessionError, ValueError, TypeError):
            self._audit("request", "denied")
            return self._respond(start_response, HTTPStatus.UNAUTHORIZED, {"error": "authentication_failed"})

    def _audit(self, event: str, outcome: str) -> None:
        # Never include cookies, authorization codes, state, tokens, or raw claims.
        logging.getLogger("smithos.identity.audit").info(json.dumps({
            "component": "identity-gateway",
            "event": event,
            "outcome": outcome,
            "timestamp": int(time.time()),
        }, separators=(",", ":")))

    def _cookies(self, environ):
        jar = cookies.SimpleCookie()
        try:
            jar.load(environ.get("HTTP_COOKIE", ""))
        except cookies.CookieError:
            return {}
        return {name: morsel.value for name, morsel in jar.items()}

    def _login(self, start_response):
        transaction, authorization_url = self.oidc.begin_login()
        binding = secrets.token_urlsafe(32)
        self.transactions.put(transaction, binding)
        self._audit("login_started", "accepted")
        return self._respond(
            start_response, HTTPStatus.FOUND, None,
            headers=[
                ("Location", authorization_url),
                ("Set-Cookie", f"{LOGIN_COOKIE}={binding}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600"),
            ],
        )

    def _callback(self, environ, start_response):
        raw_query = environ.get("QUERY_STRING", "")
        if len(raw_query) > 8192:
            raise GatewayError("authorization_callback_failed")
        params = parse_qs(raw_query, keep_blank_values=True, strict_parsing=False)
        if set(params) - {"code", "state", "error", "error_description", "iss"}:
            raise GatewayError("unexpected_callback_parameter")
        if "error" in params or len(params.get("code", [])) != 1 or len(params.get("state", [])) != 1:
            raise GatewayError("authorization_callback_failed")
        if "iss" in params and (len(params["iss"]) != 1 or params["iss"][0].rstrip("/") != self.oidc.config.issuer.rstrip("/")):
            raise GatewayError("authorization_response_issuer_mismatch")
        jar = self._cookies(environ)
        binding = jar.get(LOGIN_COOKIE)
        state = params["state"][0]
        transaction = self.transactions.consume(state, binding)
        identity = self.oidc.complete_login(code=params["code"][0], returned_state=state, transaction=transaction)
        credentials = self.sessions.create(identity)
        self._audit("login_completed", "success")
        return self._respond(
            start_response, HTTPStatus.SEE_OTHER, None,
            headers=[
                ("Location", self.post_login_path),
                ("Set-Cookie", f"{SESSION_COOKIE}={credentials.session_token}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={max(0, credentials.expires_at - int(time.time()))}"),
                ("Set-Cookie", f"{CSRF_COOKIE}={credentials.csrf_token}; Secure; SameSite=Strict; Path=/; Max-Age={max(0, credentials.expires_at - int(time.time()))}"),
                ("Set-Cookie", f"{LOGIN_COOKIE}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
            ],
        )

    def _session(self, environ, start_response):
        token = self._cookies(environ).get(SESSION_COOKIE)
        session = self.sessions.authenticate(token)
        return self._respond(start_response, HTTPStatus.OK, {
            "authenticated": True,
            "principal_id": session.principal_id,
            "tenant_id": session.tenant_id,
            "expires_at": session.expires_at,
        })

    def _require_same_origin(self, environ):
        if environ.get("HTTP_ORIGIN") != self.public_origin:
            raise GatewayError("origin_check_failed")

    def _rotate(self, environ, start_response):
        self._require_same_origin(environ)
        jar = self._cookies(environ)
        credentials = self.sessions.rotate(
            jar.get(SESSION_COOKIE), csrf_token=environ.get("HTTP_X_CSRF_TOKEN", ""),
        )
        self._audit("session_rotated", "success")
        max_age = max(0, credentials.expires_at - int(time.time()))
        return self._respond(
            start_response, HTTPStatus.OK, {"rotated": True},
            headers=[
                ("Set-Cookie", f"{SESSION_COOKIE}={credentials.session_token}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"),
                ("Set-Cookie", f"{CSRF_COOKIE}={credentials.csrf_token}; Secure; SameSite=Strict; Path=/; Max-Age={max_age}"),
            ],
        )

    def _logout(self, environ, start_response):
        self._require_same_origin(environ)
        jar = self._cookies(environ)
        self.sessions.revoke(
            jar.get(SESSION_COOKIE), csrf_token=environ.get("HTTP_X_CSRF_TOKEN", ""),
        )
        self._audit("logout", "success")
        return self._respond(
            start_response, HTTPStatus.OK, {"logged_out": True},
            headers=[
                ("Set-Cookie", f"{SESSION_COOKIE}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
                ("Set-Cookie", f"{CSRF_COOKIE}=; Secure; SameSite=Strict; Path=/; Max-Age=0"),
            ],
        )

    def _respond(self, start_response, status, body, headers=None):
        payload = b"" if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        response_headers = [
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        ]
        if body is not None:
            response_headers.append(("Content-Type", "application/json; charset=utf-8"))
        response_headers.append(("Content-Length", str(len(payload))))
        response_headers.extend(headers or [])
        start_response(f"{status.value} {status.phrase}", response_headers)
        return [payload]
