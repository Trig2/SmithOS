#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this integration check as root in an isolated CI runner." >&2
  exit 2
fi

for command in openssl softhsm2-util pkcs11-tool dpkg-query python3; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "Missing PKCS#11 integration dependency: $command" >&2
    exit 2
  }
done

tmp="$(mktemp -d /run/smithos-pkcs11-ci.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
chmod 700 "$tmp"
mkdir -m 700 "$tmp/tokens" "$tmp/credentials" "$tmp/state"
cat > "$tmp/softhsm2.conf" <<EOF
directories.tokendir = $tmp/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
EOF
export SOFTHSM2_CONF="$tmp/softhsm2.conf"
# The provider adapter deliberately starts OpenSSL with a minimal environment.
# Configure SoftHSM through its system default so token discovery does not rely
# on inheriting a test-only environment variable.
install -m 0644 "$tmp/softhsm2.conf" /etc/softhsm/softhsm2.conf

softhsm_module="$(dpkg -L libsofthsm2 2>/dev/null | grep '/libsofthsm2\.so$' | head -n 1)"
provider_module="$(dpkg -L pkcs11-provider 2>/dev/null | grep '/pkcs11\.so$' | head -n 1)"
test -n "$softhsm_module"
test -n "$provider_module"
test -f "$softhsm_module"
test -f "$provider_module"

softhsm2-util --init-token --free --label SmithOS --so-pin 12345678 --pin 123456
pkcs11-tool --module "$softhsm_module" --token-label SmithOS --login --pin 123456 \
  --keypairgen --key-type EC:prime256v1 --id 01 --label smithos-device
pkcs11-tool --module "$softhsm_module" --token-label SmithOS --login --pin 123456 \
  --keypairgen --key-type EC:prime256v1 --id 02 --label smithos-ca

printf '%s' '123456' > "$tmp/credentials/pkcs11-pin"
chmod 600 "$tmp/credentials/pkcs11-pin"
cat > "$tmp/openssl-pkcs11.cnf" <<EOF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = $provider_module
pkcs11-module-path = $softhsm_module
activate = 1
EOF
chmod 600 "$tmp/openssl-pkcs11.cnf"

export OPENSSL_CONF="$tmp/openssl-pkcs11.cnf"
export SMITHOS_TEST_PIN_FILE="$tmp/credentials/pkcs11-pin"
set +e
openssl pkey -provider-path "$(dirname "$provider_module")" -provider default -provider pkcs11 \
  -in "pkcs11:token=SmithOS;object=smithos-device;type=private;pin-source=file://$tmp/credentials/pkcs11-pin" \
  -pubout -out /dev/null 2>"$tmp/provider-diagnostic.log"
probe_status=$?
set -e
if [ "$probe_status" -ne 0 ]; then
  echo "PKCS#11 provider diagnostic (PIN value omitted):"
  sed -E 's/(pin-value=)[^; ]+/\\1[REDACTED]/g' "$tmp/provider-diagnostic.log"
fi
set +e
openssl req -new -provider-path "$(dirname "$provider_module")" -provider default -provider pkcs11 \
  -key "pkcs11:token=SmithOS;object=smithos-device;type=private;pin-source=file://$tmp/credentials/pkcs11-pin" \
  -subj "/CN=SmithOS Device softhsm-ci" -out "$tmp/direct-request.pem" -outform PEM \
  2>"$tmp/request-diagnostic.log"
request_status=$?
set -e
if [ "$request_status" -ne 0 ]; then
  echo "CSR provider diagnostic (PIN value omitted):"
  sed -E 's/(pin-value=)[^; ]+/\\1[REDACTED]/g' "$tmp/request-diagnostic.log"
fi
PYTHONPATH=agent-os/fleet:agent-os/access python3 - "$tmp" "$provider_module" <<'PY'
import json
import ssl
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from smithos_device_keystore_pkcs11 import PKCS11DeviceKeyProvider
from agent_os_fleet.mtls_transport import OpenSSLMTLSJSONTransport

root = Path(sys.argv[1])
provider_module = Path(sys.argv[2])

def diagnostic_runner(argv, **kwargs):
    kwargs["stderr"] = subprocess.PIPE
    result = subprocess.run(argv, **kwargs)
    if result.returncode:
        print("OpenSSL adapter command failed:", " ".join(argv[:8]), file=sys.stderr)
        diagnostic = result.stderr.decode("utf-8", "replace") if result.stderr else ""
        print(diagnostic[:4096], file=sys.stderr)
    return result

provider = PKCS11DeviceKeyProvider(
    openssl=Path("/usr/bin/openssl"),
    provider_path=provider_module.parent,
    openssl_config=root / "openssl-pkcs11.cnf",
    key_uri="pkcs11:token=SmithOS;object=smithos-device;type=private",
    certificate_path=root / "state/device.crt",
    pin_path=root / "credentials/pkcs11-pin",
    runner=diagnostic_runner,
)

csr_pem = provider.create_csr(device_label="softhsm-ci")
csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
assert csr.is_signature_valid
challenge = b"SmithOS PKCS11 SoftHSM integration challenge"
signature = provider.sign(challenge)
csr.public_key().verify(signature, challenge, ec.ECDSA(hashes.SHA256()))

now = datetime.now(timezone.utc)
def make_ca(common_name):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=7)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert

client_ca_key, client_ca = make_ca("SmithOS CI Device Issuer")
client_leaf = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(client_ca.subject)
    .public_key(csr.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
    .not_valid_after((now + timedelta(days=3)).replace(tzinfo=None))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    .sign(client_ca_key, hashes.SHA256()))
provider.install_certificate(client_leaf.public_bytes(serialization.Encoding.PEM).decode("ascii"))
assert provider.certificate_pem()

server_ca_key, server_ca = make_ca("SmithOS CI Server Issuer")
server_key = ec.generate_private_key(ec.SECP256R1())
server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
server_cert = (x509.CertificateBuilder().subject_name(server_name).issuer_name(server_ca.subject)
    .public_key(server_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
    .not_valid_after((now + timedelta(days=3)).replace(tzinfo=None))
    .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    .sign(server_ca_key, hashes.SHA256()))

def write_pem(path, value):
    path.write_bytes(value.public_bytes(serialization.Encoding.PEM))
    path.chmod(0o600)

write_pem(root / "client-ca.pem", client_ca)
write_pem(root / "server-ca.pem", server_ca)
write_pem(root / "server.crt", server_cert)
(root / "server.key").write_bytes(server_key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))
(root / "server.key").chmod(0o600)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        request = self.rfile.read(length)
        if self.path != "/fleet/v1/inventory" or json.loads(request) != {"sequence": 7}:
            self.send_error(400)
            return
        body = b'{"accepted":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_context.load_cert_chain(root / "server.crt", root / "server.key")
server_context.verify_mode = ssl.CERT_REQUIRED
server_context.load_verify_locations(cafile=str(root / "client-ca.pem"))
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.socket = server_context.wrap_socket(server.socket, server_side=True)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    transport = OpenSSLMTLSJSONTransport(
        f"https://localhost:{server.server_port}",
        openssl=Path("/usr/bin/openssl"),
        provider_path=provider_module.parent,
        openssl_config=root / "openssl-pkcs11.cnf",
        key_uri="pkcs11:token=SmithOS;object=smithos-device;type=private",
        pin_path=root / "credentials/pkcs11-pin",
        certificate_path=root / "state/device.crt",
        trusted_ca_file=root / "server-ca.pem", runner=diagnostic_runner,
    )
    result = transport.post("/fleet/v1/inventory", {"sequence": 7})
    assert result == {"accepted": True}, result
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


# Generate a second P-256 key inside SoftHSM for the CA issuer. The private
# key is addressed only by PKCS#11 URI and used through the opaque signer API.
ca_key_uri = "pkcs11:token=SmithOS;object=smithos-ca;type=private"
ca_provider = PKCS11DeviceKeyProvider(
    openssl=Path("/usr/bin/openssl"), provider_path=provider_module.parent,
    openssl_config=root / "openssl-pkcs11.cnf", key_uri=ca_key_uri,
    certificate_path=root / "state/ca.crt",
    pin_path=root / "credentials/pkcs11-pin", runner=diagnostic_runner,
)
ca_uri = ca_key_uri + ";pin-source=file://" + str(root / "credentials/pkcs11-pin")
# SmithOS root profile is deliberately exact: only critical BasicConstraints
# and KeyUsage are allowed. OpenSSL's default req extensions add SKI, so use
# an explicit minimal extension section for this test root.
with (root / "openssl-pkcs11.cnf").open("a", encoding="ascii") as config:
    config.write(
        "\n[smithos_ca]\n"
        "basicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,digitalSignature,keyCertSign,cRLSign\n"
    )
ca_csr_pem = ca_provider._run([
    "req", "-new", "-key", ca_uri, "-subj",
    "/CN=SmithOS SoftHSM Device Issuer", "-outform", "PEM",
], maximum=16384)
ca_csr = x509.load_pem_x509_csr(ca_csr_pem)
assert ca_csr.is_signature_valid

# Build the self-signed root TBSCertificate ourselves. OpenSSL's x509 -req
# command injects an SKI into self-signed output even when CSR extensions are
# cleared; deterministic DER construction keeps the root profile exact.
from agent_os_fleet.signing import CertificateExtensionSpec
from agent_os_fleet.x509_der import (
    encode_bit_string, encode_sequence, encode_tbs_certificate,
)
signature_algorithm_der = bytes.fromhex("300a06082a8648ce3d040302")
ca_public_spki = ca_csr.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
)
ca_name_der = ca_csr.subject.public_bytes()
ca_not_before = (datetime.now(timezone.utc) - timedelta(minutes=1)).replace(microsecond=0)
ca_not_after = (datetime.now(timezone.utc) + timedelta(days=7)).replace(microsecond=0)
root_extensions = (
    CertificateExtensionSpec(
        "2.5.29.19", True, bytes.fromhex("30060101ff020100")
    ),
    CertificateExtensionSpec(
        "2.5.29.15", True, bytes.fromhex("03020186")
    ),
)
root_tbs = encode_tbs_certificate(
    serial_number=x509.random_serial_number(),
    signature_algorithm_der=signature_algorithm_der,
    issuer_name_der=ca_name_der,
    not_before=ca_not_before,
    not_after=ca_not_after,
    subject_name_der=ca_name_der,
    subject_public_key_info_der=ca_public_spki,
    extensions=root_extensions,
)
root_signature = ca_provider.sign(root_tbs)
root_der = encode_sequence(
    root_tbs, signature_algorithm_der, encode_bit_string(root_signature)
)
ca_certificate = x509.load_der_x509_certificate(root_der)
ca_certificate.public_key().verify(
    ca_certificate.signature, ca_certificate.tbs_certificate_bytes,
    ec.ECDSA(ca_certificate.signature_hash_algorithm),
)
assert [(ext.oid.dotted_string, ext.critical) for ext in ca_certificate.extensions] == [
    ("2.5.29.19", True), ("2.5.29.15", True),
]
print("CA profile:", [(ext.oid.dotted_string, ext.critical) for ext in ca_certificate.extensions])


import base64
import hashlib
from agent_os_fleet.service import DeviceFleetService, FleetAdminContext
from agent_os_fleet.certificates import DeviceCertificateAuthority, CertificateDenied
from agent_os_fleet.pkcs11_ca_signer import (
    PKCS11CertificateSigningAdapter, PKCS11CertificateSigningError,
)

class TokenIssuer:
    issuer_certificate = ca_certificate
    def __init__(self, adapter):
        self.adapter = adapter
        self.last_request = None
    def sign_request(self, request):
        self.last_request = request
        return self.adapter.sign_request(request)

issuer_adapter = PKCS11CertificateSigningAdapter(ca_certificate, ca_provider)

# Exercise the production gateway factory with the real SoftHSM CA object.
# Its configuration is root-owned, while the PIN is supplied as a systemd
# credential file and never appears in the JSON or process environment.
from agent_os_access.pkcs11_issuer_factory import (
    create_pkcs11_issuer_signer, PKCS11IssuerConfigurationError,
)
factory_credentials = root / "credentials/issuer"
factory_credentials.mkdir(mode=0o700)
factory_pin = factory_credentials / "pkcs11-issuer-pin"
factory_pin.write_text("123456", encoding="ascii")
factory_pin.chmod(0o600)
factory_state = root / "state/factory-issuer"
factory_config = root / "issuer-config.json"

def write_factory_config(uri):
    factory_config.write_text(json.dumps({
        "openssl": "/usr/bin/openssl",
        "provider_path": str(provider_module.parent),
        "openssl_config": str(root / "openssl-pkcs11.cnf"),
        "key_uri": uri,
    }), encoding="utf-8")
    factory_config.chmod(0o600)

write_factory_config(ca_key_uri)
factory_signer = create_pkcs11_issuer_signer(
    config_path=factory_config, pin_path=factory_pin,
    state_directory=factory_state, issuer_certificate=ca_certificate,
)
assert factory_signer.issuer_certificate.fingerprint(hashes.SHA256()) == ca_certificate.fingerprint(hashes.SHA256())
# The configured device key is valid but is not the CA key; factory startup
# must reject it before the service can accept enrollment requests.
write_factory_config("pkcs11:token=SmithOS;object=smithos-device;type=private")
try:
    create_pkcs11_issuer_signer(
        config_path=factory_config, pin_path=factory_pin,
        state_directory=factory_state, issuer_certificate=ca_certificate,
    )
    raise AssertionError("factory accepted a non-issuer token key")
except PKCS11IssuerConfigurationError:
    pass
# A wrong PIN must fail during factory key/certificate binding, not later
# during the first issuance request.
write_factory_config(ca_key_uri)
factory_pin.write_text("999999", encoding="ascii")
factory_pin.chmod(0o600)
try:
    create_pkcs11_issuer_signer(
        config_path=factory_config, pin_path=factory_pin,
        state_directory=factory_state, issuer_certificate=ca_certificate,
    )
    raise AssertionError("factory accepted an invalid token PIN")
except PKCS11IssuerConfigurationError:
    pass
factory_pin.write_text("123456", encoding="ascii")
factory_pin.chmod(0o600)
print("Production PKCS#11 issuer factory, opaque CA key binding, wrong-key and wrong-PIN rejection passed")
# A valid PKCS#11 key is not sufficient: it must be the key whose public
# component is certified by this exact issuer certificate.
try:
    PKCS11CertificateSigningAdapter(ca_certificate, provider)
    raise AssertionError("mismatched PKCS#11 issuer key was accepted")
except ValueError as error:
    assert str(error) == "pkcs11_key_does_not_match_issuer_certificate", error
issuer = TokenIssuer(issuer_adapter)
fleet_db = root / "state/fleet.sqlite3"
certificate_db = root / "state/certificates.sqlite3"
fleet = DeviceFleetService(fleet_db, certificate_database=certificate_db)
admin = FleetAdminContext("admin:softhsm-ci", "tenant-softhsm", True, True)
grant = fleet.create_enrollment_grant(admin, platform="smithos-linux")
challenge_data = fleet.begin_enrollment(
    grant, platform="smithos-linux", csr_pem=csr_pem, agent_version="ci",
)
challenge_bytes = base64.urlsafe_b64decode(
    challenge_data["challenge"] + "=" * (-len(challenge_data["challenge"]) % 4)
)
proof_message = (
    "SmithOS-Device-Enroll-v1:" + challenge_data["challenge_id"] + ":"
    + hashlib.sha256(challenge_bytes).hexdigest() + ":"
    + challenge_data["csr_thumbprint"]
).encode()
proof = base64.urlsafe_b64encode(provider.sign(proof_message)).rstrip(b"=").decode()
device = fleet.complete_enrollment(
    grant, challenge_id=challenge_data["challenge_id"], signature=proof,
)
authority = DeviceCertificateAuthority(
    certificate_db, fleet, issuer,
    clock=lambda: datetime.now(timezone.utc),
)
issued_result = authority.issue(device["device_id"])
# A request cannot substitute another self-signed issuer, even if its DER is
# structurally valid. The adapter must reject it before invoking the token.
from dataclasses import replace
other_ca_key, other_ca = make_ca("Untrusted substituted issuer")
substituted_request = replace(
    issuer.last_request,
    issuer_certificate_der=other_ca.public_bytes(serialization.Encoding.DER),
)
try:
    issuer_adapter.sign_request(substituted_request)
    raise AssertionError("substituted issuer certificate was accepted")
except PKCS11CertificateSigningError as error:
    assert str(error) == "issuer_certificate_mismatch", error
issued = x509.load_pem_x509_certificate(issued_result.certificate_pem.encode("ascii"))
assert len(issued.extensions) == 7
assert issued.subject.rfc4514_string() == "CN=SmithOS Device " + device["device_id"]
ca_certificate.public_key().verify(
    issued.signature, issued.tbs_certificate_bytes,
    ec.ECDSA(issued.signature_hash_algorithm),
)
fleet.transition_device(admin, device["device_id"], "active")
authenticated = authority.authenticate(issued_result.certificate_pem)
assert authenticated.device_id == device["device_id"]
assert authenticated.tenant_id == "tenant-softhsm"

# A token signing failure during renewal must leave the existing certificate active.
original_sign = ca_provider.sign
def fail_sign(_message):
    raise RuntimeError("simulated_token_failure")
ca_provider.sign = fail_sign
try:
    try:
        authority.renew(device["device_id"], issued_result.fingerprint_sha256)
        raise AssertionError("renewal unexpectedly succeeded")
    except CertificateDenied:
        pass
finally:
    ca_provider.sign = original_sign
import sqlite3
with sqlite3.connect(certificate_db) as db:
    rows = db.execute(
        "SELECT fingerprint,status FROM device_certificates WHERE device_id=?",
        (device["device_id"],),
    ).fetchall()
assert rows == [(issued_result.fingerprint_sha256, "active")], rows

print("Full DeviceCertificateAuthority issuance, activation, authentication and failed-renewal safety passed with SoftHSM")
PY