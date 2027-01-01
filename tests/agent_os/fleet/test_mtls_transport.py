import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

from agent_os_fleet.mtls_transport import OpenSSLMTLSJSONTransport, MTLSJSONTransportError


class OpenSSLMTLSJSONTransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.openssl = root / "openssl"
        self.openssl.write_text("#!/bin/sh\n")
        self.openssl.chmod(0o700)
        self.provider = root / "providers"
        self.provider.mkdir()
        self.config = root / "openssl.cnf"
        self.config.write_text("openssl_conf = openssl_init\n")
        self.cert = root / "device.crt"
        self.cert.write_text("-----BEGIN CERTIFICATE-----\n")
        self.ca = root / "server-ca.pem"
        self.ca.write_text("-----BEGIN CERTIFICATE-----\n")
        self.credentials = root / "credentials"
        self.credentials.mkdir(mode=0o700)
        self.pin = self.credentials / "pkcs11-pin"
        self.pin.write_text("not-an-argv-pin")
        self.pin.chmod(0o600)
        self.captured = {}
        def runner(argv, **kwargs):
            self.captured["argv"] = argv
            self.captured["env"] = kwargs["env"]
            self.captured["input"] = kwargs["input"]
            return SimpleNamespace(
                returncode=0,
                stdout=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
            )
        self.transport = OpenSSLMTLSJSONTransport(
            "https://fleet.example", openssl=self.openssl,
            provider_path=self.provider, openssl_config=self.config,
            key_uri="pkcs11:token=SmithOS;object=smithos-device;type=private",
            pin_path=self.pin, certificate_path=self.cert,
            trusted_ca_file=self.ca, runner=runner,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_posts_over_verified_mtls_with_pkcs11_key_uri(self):
        self.assertEqual(self.transport.post("/fleet/v1/inventory", {"sequence": 1}), {"ok": True})
        argv = self.captured["argv"]
        self.assertIn("-verify_return_error", argv)
        self.assertIn("-verify_hostname", argv)
        self.assertIn("fleet.example", argv)
        self.assertIn("-CAfile", argv)
        self.assertIn("-cert", argv)
        key = argv[argv.index("-key") + 1]
        self.assertIn("pkcs11:", key)
        self.assertIn("pin-source=file://", key)
        self.assertNotIn("not-an-argv-pin", " ".join(argv))
        self.assertNotIn("not-an-argv-pin", str(self.captured["env"]))
        self.assertEqual(self.captured["env"]["OPENSSL_CONF"], str(self.config))

    def test_gets_bounded_pem_bytes_over_verified_mtls(self):
        pem=b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        raw=(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\n"
             + b"Content-Length: "+str(len(pem)).encode()+b"\r\nCache-Control: no-store\r\n\r\n"+pem)
        def runner(argv, **kwargs):
            self.captured["argv"] = argv
            self.captured["input"] = kwargs["input"]
            return SimpleNamespace(returncode=0, stdout=raw)
        self.transport.runner=runner
        self.assertEqual(self.transport.get_bytes("/fleet-mtls/v1/issuer-bundle-rollouts/00000000-0000-0000-0000-000000000000/bundle"),pem)
        self.assertTrue(self.captured["input"].startswith(b"GET "))
        self.assertIn("-verify_return_error", self.captured["argv"])

    def test_binary_download_rejects_redirect_chunked_and_wrong_content_type(self):
        cases=(
            b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\nx",
        )
        for raw in cases:
            self.transport.runner=lambda *a,_raw=raw,**k: SimpleNamespace(returncode=0,stdout=_raw)
            with self.assertRaises(MTLSJSONTransportError):
                self.transport.get_bytes("/bundle")

    def test_rejects_redirect_and_invalid_response(self):
        self.transport.runner = lambda *a, **k: SimpleNamespace(
            returncode=0,
            stdout=b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
        )
        with self.assertRaises(MTLSJSONTransportError):
            self.transport.post("/fleet/v1/inventory", {})

    def test_rejects_duplicate_headers_and_json_keys(self):
        for raw in (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 19\r\n\r\n{\"ok\":true,\"ok\":0}",
        ):
            self.transport.runner = lambda *a, _raw=raw, **k: SimpleNamespace(returncode=0, stdout=_raw)
            with self.assertRaises(MTLSJSONTransportError):
                self.transport.post("/fleet/v1/inventory", {})

    def test_rejects_invalid_paths_and_non_https_origin(self):
        for path in ("//evil.example/x", "/../admin", "/fleet?x=1"):
            with self.assertRaises(ValueError):
                self.transport.post(path, {})
        with self.assertRaises(ValueError):
            OpenSSLMTLSJSONTransport(
                "http://fleet.example", openssl=self.openssl,
                provider_path=self.provider, openssl_config=self.config,
                key_uri="pkcs11:token=SmithOS;object=smithos-device;type=private",
                pin_path=self.pin, certificate_path=self.cert,
                trusted_ca_file=self.ca,
            )

    def test_maps_timeout_to_safe_error(self):
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired("openssl", 1)
        self.transport.runner = timeout
        with self.assertRaises(MTLSJSONTransportError):
            self.transport.post("/fleet/v1/inventory", {})


if __name__ == "__main__":
    unittest.main()
