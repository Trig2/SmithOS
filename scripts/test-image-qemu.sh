#!/bin/sh
# Boot the SmithOS live ISO in QEMU and look for the systemd multi-user target.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
IMAGE=${1:-"$REPO_ROOT/dist/smithos-live-amd64.iso"}
LOG_DIR="$REPO_ROOT/.build"
LOG_FILE="$LOG_DIR/qemu-boot.log"
BOOT_TIMEOUT=${SMITHOS_QEMU_TIMEOUT:-120}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[ -f "$IMAGE" ] || fail "image not found: $IMAGE"
command -v qemu-system-x86_64 >/dev/null 2>&1 || fail "qemu-system-x86_64 is required"
command -v timeout >/dev/null 2>&1 || fail "timeout is required"
mkdir -p "$LOG_DIR"
rm -f "$LOG_FILE"

printf 'Booting %s in QEMU (timeout: %ss)\n' "$IMAGE" "$BOOT_TIMEOUT"
set +e
timeout --signal=TERM --kill-after=10s "$BOOT_TIMEOUT" \
    qemu-system-x86_64 \
        -machine accel=tcg \
        -cpu max \
        -m 2048 \
        -smp 2 \
        -cdrom "$IMAGE" \
        -boot d \
        -display none \
        -serial "file:$LOG_FILE" \
        -monitor none \
        -no-reboot
QEMU_STATUS=$?
set -e

if grep -Eiq 'Reached target .*Multi-User System|Debian GNU/Linux.*login:' "$LOG_FILE"; then
    printf '%s\n' "QEMU boot smoke test passed (system reached a login-capable state)."
    printf 'Serial log: %s\n' "$LOG_FILE"
    exit 0
fi

printf 'QEMU exited with status %s; boot marker not found.\n' "$QEMU_STATUS" >&2
if [ -f "$LOG_FILE" ]; then
    tail -n 80 "$LOG_FILE" >&2 || true
fi
fail "QEMU boot smoke test failed"
