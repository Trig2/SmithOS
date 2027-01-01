import tempfile
import unittest
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

from cryptography.fernet import Fernet

from agent_os_access.gateway import (
    CSRF_COOKIE, LOGIN_COOKIE, SESSION_COOKIE, GatewayError,
    IdentityGateway, OIDCTransactionStore,
)
from agent_os_access.oidc import HumanIdentity, LoginTransaction
from agent_os_access.sessions import SessionService


class FakeOIDC:
    def __init__(self):
        self.config = SimpleNamespace(issuer="https://id.example.test")
        self.transaction = LoginTransaction(
            state="s" * 43, nonce="n" * 43, code_verifier="v" * 64, created_at=int(time.time())
        )

    def begin_login(self):
        return self.transaction, "https://id.example.test/authorize?state=" + self.transaction.state

    def complete_login(self, *, code, returned_state, transaction):
        if code != "valid-code" or returned_state != transaction.state:
            raise ValueError("invalid fake callback")
        return HumanIdentity(
            issuer="https://id.example.test", subject="subject-1",
            principal_id="https://id.example.test|subject-1", tenant_id="tenant-a",
            authenticated_at=1_800_000_000, claims={},
        )


class IdentityGatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.sessions = SessionService(root / "sessions" / "sessions.sqlite3")
        self.transactions = OIDCTransactionStore(
            root / "transactions" / "transactions.sqlite3", Fernet.generate_key()
        )
        self.oidc = FakeOIDC()
        self.app = IdentityGateway(
            self.oidc, self.sessions, self.transactions,
            public_origin="https://smithos.example.test",
            post_login_path="/console",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, path, method="GET", query="", cookie="", headers=None):
        environ = {
            "REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query,
            "HTTP_COOKIE": cookie, "wsgi.input": None,
        }
        for key, value in (headers or {}).items():
            environ[key] = value
        captured = {}
        def start_response(status, response_headers):
            captured["status"] = status
            captured["headers"] = response_headers
        body = b"".join(self.app(environ, start_response))
        return captured, body

    def header_values(self, response, name):
        return [v for k, v in response["headers"] if k.lower() == name.lower()]

    def cookie_value(self, set_cookie, name):
        prefix = name + "="
        return next(part.split(";", 1)[0][len(prefix):] for part in set_cookie.split("; ") if part.startswith(prefix))

    def test_health_endpoint_is_non_sensitive(self):
        response, body = self.request("/healthz")
        self.assertTrue(response["status"].startswith("200"))
        self.assertEqual(body, b'{"status":"ok"}')
        self.assertEqual(self.header_values(response, "Cache-Control"), ["no-store"])

    def test_login_sets_browser_binding_cookie_and_redirects(self):
        response, body = self.request("/auth/login")
        self.assertTrue(response["status"].startswith("302"))
        self.assertEqual(body, b"")
        self.assertEqual(self.header_values(response, "Location"), ["https://id.example.test/authorize?state=" + self.oidc.transaction.state])
        cookie = self.header_values(response, "Set-Cookie")[0]
        self.assertIn(LOGIN_COOKIE + "=", cookie)
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_callback_consumes_transaction_and_sets_secure_session_cookies(self):
        self.transactions.put(self.oidc.transaction, "b" * 43)
        response, _ = self.request(
            "/auth/callback", query="code=valid-code&state=" + self.oidc.transaction.state + "&iss=https%3A%2F%2Fid.example.test",
            cookie=LOGIN_COOKIE + "=" + "b" * 43,
        )
        self.assertTrue(response["status"].startswith("303"))
        self.assertEqual(self.header_values(response, "Location"), ["/console"])
        cookies_out = self.header_values(response, "Set-Cookie")
        session_cookie = next(x for x in cookies_out if x.startswith(SESSION_COOKIE + "="))
        csrf_cookie = next(x for x in cookies_out if x.startswith(CSRF_COOKIE + "="))
        self.assertIn("Secure", session_cookie)
        self.assertIn("HttpOnly", session_cookie)
        self.assertIn("SameSite=Lax", session_cookie)
        self.assertIn("Secure", csrf_cookie)
        self.assertNotIn("HttpOnly", csrf_cookie)
        token = self.cookie_value(session_cookie, SESSION_COOKIE)
        session_response, session_body = self.request("/auth/session", cookie=SESSION_COOKIE + "=" + token)
        self.assertTrue(session_response["status"].startswith("200"))
        self.assertIn(b'"tenant_id":"tenant-a"', session_body)
        replay, _ = self.request(
            "/auth/callback", query="code=valid-code&state=" + self.oidc.transaction.state,
            cookie=LOGIN_COOKIE + "=" + "b" * 43,
        )
        self.assertTrue(replay["status"].startswith("401"))

    def test_callback_rejects_authorization_response_issuer_mismatch(self):
        self.transactions.put(self.oidc.transaction, "b" * 43)
        response, _ = self.request(
            "/auth/callback",
            query="code=valid-code&state=" + self.oidc.transaction.state + "&iss=https%3A%2F%2Fevil.example",
            cookie=LOGIN_COOKIE + "=" + "b" * 43,
        )
        self.assertTrue(response["status"].startswith("401"))

    def test_callback_requires_browser_binding(self):
        self.transactions.put(self.oidc.transaction, "b" * 43)
        response, _ = self.request(
            "/auth/callback", query="code=valid-code&state=" + self.oidc.transaction.state,
            cookie=LOGIN_COOKIE + "=" + "c" * 43,
        )
        self.assertTrue(response["status"].startswith("401"))

    def test_rotate_and_logout_require_origin_and_csrf(self):
        credentials = self.sessions.create(self.oidc.complete_login(
            code="valid-code", returned_state=self.oidc.transaction.state,
            transaction=self.oidc.transaction,
        ))
        cookie = SESSION_COOKIE + "=" + credentials.session_token
        bad_origin, _ = self.request(
            "/auth/logout", method="POST", cookie=cookie,
            headers={"HTTP_ORIGIN": "https://attacker.example", "HTTP_X_CSRF_TOKEN": credentials.csrf_token},
        )
        self.assertTrue(bad_origin["status"].startswith("401"))
        rotated, _ = self.request(
            "/auth/rotate", method="POST", cookie=cookie,
            headers={"HTTP_ORIGIN": "https://smithos.example.test", "HTTP_X_CSRF_TOKEN": credentials.csrf_token},
        )
        self.assertTrue(rotated["status"].startswith("200"))
        new_cookie = next(x for x in self.header_values(rotated, "Set-Cookie") if x.startswith(SESSION_COOKIE + "="))
        new_token = self.cookie_value(new_cookie, SESSION_COOKIE)
        logged_out, _ = self.request(
            "/auth/logout", method="POST", cookie=SESSION_COOKIE + "=" + new_token,
            headers={"HTTP_ORIGIN": "https://smithos.example.test",
                     "HTTP_X_CSRF_TOKEN": self.cookie_value(
                         next(x for x in self.header_values(rotated, "Set-Cookie") if x.startswith(CSRF_COOKIE + "=")),
                         CSRF_COOKIE)},
        )
        self.assertTrue(logged_out["status"].startswith("200"))
        invalid, _ = self.request("/auth/session", cookie=SESSION_COOKIE + "=" + new_token)
        self.assertTrue(invalid["status"].startswith("401"))

    def test_transaction_store_is_one_time_and_browser_bound(self):
        transaction = self.oidc.transaction
        self.transactions.put(transaction, "b" * 43)
        with self.assertRaises(GatewayError):
            self.transactions.consume(transaction.state, "c" * 43)
        recovered = self.transactions.consume(transaction.state, "b" * 43)
        self.assertEqual(recovered, transaction)
        with self.assertRaises(GatewayError):
            self.transactions.consume(transaction.state, "b" * 43)


if __name__ == "__main__":
    unittest.main()
