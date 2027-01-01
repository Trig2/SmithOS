import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from agent_os_fleet.issuer_bundle_privilege import (
    IssuerBundlePrivilegeError, UnixSocketIssuerBundleInstaller,
    validate_bundle_against_registry, _trusted_fingerprints,
)


def root_pem():
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Privilege test CA")])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
            key_encipherment=False,data_encipherment=False,key_agreement=False,
            key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
        .sign(key,hashes.SHA256()))
    return cert


class PrivilegeHelperTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        os.chmod(self.root,0o700)
        self.db=self.root/"trust.sqlite3"
        cert=root_pem()
        pem=cert.public_bytes(serialization.Encoding.PEM).decode()
        fp=cert.fingerprint(hashes.SHA256()).hex()
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE ca_issuers (fingerprint TEXT, certificate_pem TEXT, state TEXT)")
            db.execute("INSERT INTO ca_issuers VALUES (?,?,?)",(fp,pem,"active"))
        self.db.chmod(0o600)
        self.bundle=cert.public_bytes(serialization.Encoding.PEM)

    def tearDown(self):
        self.temp.cleanup()

    def test_bundle_must_exactly_match_active_and_retiring_registry(self):
        self.assertEqual(validate_bundle_against_registry(self.bundle,str(self.db)),
                         __import__("hashlib").sha256(self.bundle).hexdigest())
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE ca_issuers SET state='compromised'")
        with self.assertRaisesRegex(IssuerBundlePrivilegeError,"empty"):
            validate_bundle_against_registry(self.bundle,str(self.db))

    def test_rejects_database_symlink(self):
        link=self.root/"link.sqlite3"
        link.symlink_to(self.db)
        with self.assertRaisesRegex(IssuerBundlePrivilegeError,"symlink"):
            _trusted_fingerprints(str(link))

    def test_rpc_client_rejects_invalid_bundle_without_connecting(self):
        client=UnixSocketIssuerBundleInstaller(self.root/"missing.sock")
        from agent_os_fleet.issuer_bundle_installer import IssuerBundleInstallError
        with self.assertRaisesRegex(IssuerBundleInstallError,"size_invalid"):
            client.install(b"")


if __name__=="__main__":
    unittest.main()
