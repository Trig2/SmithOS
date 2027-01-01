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
PYTHONPATH=agent-os/fleet python3 - "$tmp" "$provider_module" <<'PY'
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from smithos_device_keystore_pkcs11 import PKCS11DeviceKeyProvider

root = Path(sys.argv[1])
provider_module = Path(sys.argv[2])

def diagnostic_runner(argv, **kwargs):
    # Preserve the production adapter's minimal environment and arguments,
    # but capture stderr in CI so a failing OpenSSL operation is diagnosable.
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
assert provider.public_key_thumbprint()

challenge = b"SmithOS PKCS11 SoftHSM integration challenge"
signature = provider.sign(challenge)
csr.public_key().verify(signature, challenge, ec.ECDSA(hashes.SHA256()))

now = datetime.now(timezone.utc)
ca_key = ec.generate_private_key(ec.SECP256R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS CI Issuer")])
leaf = (
    x509.CertificateBuilder()
    .subject_name(csr.subject)
    .issuer_name(ca_name)
    .public_key(csr.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
    .not_valid_after((now + timedelta(days=7)).replace(tzinfo=None))
    .sign(ca_key, hashes.SHA256())
)
leaf_pem = leaf.public_bytes(serialization.Encoding.PEM).decode("ascii")
provider.install_certificate(leaf_pem)
assert provider.certificate_pem() == leaf_pem
print("OpenSSL 3 PKCS#11 SoftHSM integration passed")
PY
