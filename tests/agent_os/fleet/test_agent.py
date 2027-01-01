import base64
from datetime import datetime, timedelta, timezone
import hashlib
import unittest
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agent_os_fleet.agent import (
    DeviceEnrollmentAgent, EnrollmentProtocolError,
)


class MemoryKeyProvider:
    def __init__(self):
        self.key=ed25519.Ed25519PrivateKey.generate()
        self.installed=None

    def create_csr(self,*,device_label):
        return x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,device_label)])
        ).sign(self.key,algorithm=None).public_bytes(serialization.Encoding.PEM).decode()

    def sign(self,message):
        return self.key.sign(message)

    def public_key_thumbprint(self):
        from agent_os_fleet.certificates import _spki_thumbprint
        return _spki_thumbprint(self.key.public_key())

    def install_certificate(self,certificate_pem):
        self.installed=certificate_pem

    def certificate_pem(self):
        return self.installed


class FakeTransport:
    def __init__(self,thumbprint):
        self.thumbprint=thumbprint
        self.calls=[]
        self.challenge=b"c"*32
        self.device_id=str(uuid.uuid4())

    def post(self,path,payload):
        self.calls.append((path,payload))
        if path.endswith("/challenge"):
            return {
                "schema_version":"1.0",
                "challenge_id":str(uuid.uuid4()),
                "challenge":base64.urlsafe_b64encode(self.challenge).rstrip(b"=").decode(),
                "csr_thumbprint":self.thumbprint,
                "expires_at":(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat(),
            }
        return {
            "device_id":self.device_id,"tenant_id":"tenant-a",
            "lifecycle_state":"pending","key_thumbprint":self.thumbprint,
            "certificate_issuance":"not_configured",
        }


class DeviceEnrollmentAgentTests(unittest.TestCase):
    def setUp(self):
        self.provider=MemoryKeyProvider()
        self.transport=FakeTransport(self.provider.public_key_thumbprint())
        self.agent=DeviceEnrollmentAgent(
            self.provider,self.transport,platform="smithos-linux",agent_version="0.1.0"
        )

    def test_enrollment_proves_key_possession_and_returns_pending_device(self):
        result=self.agent.enroll("sos_enroll_"+"A"*32,device_label="test-device")
        self.assertEqual(result.device_id,self.transport.device_id)
        self.assertEqual(result.lifecycle_state,"pending")
        self.assertEqual(len(self.transport.calls),2)
        complete=self.transport.calls[1][1]
        self.assertEqual(complete["enrollment_grant"],"sos_enroll_"+"A"*32)
        self.assertRegex(complete["signature"],r"^[A-Za-z0-9_-]{86,}$")

    def test_server_thumbprint_mismatch_fails_before_completion(self):
        self.transport.thumbprint="0"*64
        with self.assertRaises(EnrollmentProtocolError):
            self.agent.enroll("sos_enroll_"+"A"*32,device_label="test-device")
        self.assertEqual(len(self.transport.calls),1)

    def test_invalid_server_completion_is_rejected(self):
        class BadTransport(FakeTransport):
            def post(self,path,payload):
                result=super().post(path,payload)
                if path.endswith("/complete"):
                    result["lifecycle_state"]="active"
                return result
        transport=BadTransport(self.provider.public_key_thumbprint())
        agent=DeviceEnrollmentAgent(self.provider,transport,platform="smithos-linux",agent_version="0.1.0")
        with self.assertRaises(EnrollmentProtocolError):
            agent.enroll("sos_enroll_"+"A"*32,device_label="test-device")

    def test_certificate_install_requires_configured_trust_anchor(self):
        with self.assertRaises(EnrollmentProtocolError):
            self.agent.install_certificate("not a certificate",device_id=str(uuid.uuid4()))


if __name__=="__main__":
    unittest.main()
