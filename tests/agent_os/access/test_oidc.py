import base64
import hashlib
import json
import unittest
import time
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from agent_os_access.oidc import OIDCClient, OIDCConfig, OIDCError


class OIDCTests(unittest.TestCase):
    def setUp(self):
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public = self.private.public_key()
        self.now = int(time.time())
        self.config = OIDCConfig(
            issuer="https://id.example.test",
            client_id="smithos-client",
            redirect_uri="https://app.example.test/oidc/callback",
        )
        self.metadata = {
            "issuer": self.config.issuer,
            "authorization_endpoint": "https://id.example.test/authorize",
            "token_endpoint": "https://id.example.test/token",
            "jwks_uri": "https://id.example.test/keys",
            "response_types_supported": ["code"],
        }
        numbers = self.public.public_numbers()
        def b64(value):
            return base64.urlsafe_b64encode(value.to_bytes((value.bit_length()+7)//8, "big")).rstrip(b"=").decode()
        self.jwks = {"keys": [{
            "kty": "RSA", "kid": "key-1", "use": "sig", "alg": "RS256",
            "n": b64(numbers.n), "e": b64(numbers.e),
        }]}
        self.last_form = None

        def get_json(url, timeout):
            return self.metadata if url.endswith("openid-configuration") else self.jwks

        def post_json(url, form, timeout):
            self.last_form = form
            token = jwt.encode({
                "iss": self.config.issuer, "sub": "user-42",
                "aud": self.config.client_id, "exp": self.now + 300,
                "iat": self.now, "nonce": self.expected_nonce,
                "auth_time": self.now - 10,
            }, self.private, algorithm="RS256", headers={"kid": "key-1"})
            return {"id_token": token, "access_token": "not-returned-to-caller"}
        self.post_json = post_json
        self.client = OIDCClient(
            self.config, lambda claims: "tenant-mapped-by-server",
            get_json=get_json, post_json=post_json, clock=lambda: self.now,
        )

    def test_authorization_code_pkce_and_identity_validation(self):
        transaction, url = self.client.begin_login()
        self.expected_nonce = transaction.nonce
        query = parse_qs(urlparse(url).query)
        expected = base64.urlsafe_b64encode(hashlib.sha256(transaction.code_verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(query["code_challenge"], [expected])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        identity = self.client.complete_login(code="auth-code", returned_state=transaction.state, transaction=transaction)
        self.assertEqual(identity.principal_id, "https://id.example.test|user-42")
        self.assertEqual(identity.tenant_id, "tenant-mapped-by-server")
        self.assertEqual(self.last_form["code_verifier"], transaction.code_verifier)

    def test_rejects_state_mismatch_before_exchange(self):
        transaction, _ = self.client.begin_login()
        with self.assertRaisesRegex(OIDCError, "state_mismatch"):
            self.client.complete_login(code="auth-code", returned_state="wrong", transaction=transaction)
        self.assertIsNone(self.last_form)

    def test_rejects_issuer_mismatch_in_discovery(self):
        self.metadata["issuer"] = "https://attacker.example"
        with self.assertRaisesRegex(OIDCError, "issuer_metadata_mismatch"):
            self.client.begin_login()

    def test_rejects_jwks_algorithm_mismatch(self):
        transaction, _ = self.client.begin_login()
        self.expected_nonce = transaction.nonce
        self.jwks["keys"][0]["alg"] = "PS256"
        with self.assertRaisesRegex(OIDCError, "signing_key_algorithm_mismatch"):
            self.client.complete_login(code="auth-code", returned_state=transaction.state, transaction=transaction)

    def test_rejects_non_string_state(self):
        transaction, _ = self.client.begin_login()
        with self.assertRaisesRegex(OIDCError, "state_mismatch"):
            self.client.complete_login(code="auth-code", returned_state=None, transaction=transaction)

    def test_rejects_nonce_mismatch(self):
        transaction, _ = self.client.begin_login()
        self.expected_nonce = "different"
        with self.assertRaisesRegex(OIDCError, "nonce_mismatch"):
            self.client.complete_login(code="auth-code", returned_state=transaction.state, transaction=transaction)


if __name__ == "__main__":
    unittest.main()
