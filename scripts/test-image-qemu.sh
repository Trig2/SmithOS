#!/bin/sh
# Boot the SmithOS live ISO in QEMU and capture both VGA and serial diagnostics.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
IMAGE=${1:-"$REPO_ROOT/dist/smithos-live-amd64.iso"}
LOG_DIR="$REPO_ROOT/.build"
SERIAL_LOG="$LOG_DIR/qemu-serial.log"
CONSOLE_LOG="$LOG_DIR/qemu-console.log"
BOOT_TIMEOUT=${SMITHOS_QEMU_TIMEOUT:-360}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[ -f "$IMAGE" ] || fail "image not found: $IMAGE"
command -v qemu-system-x86_64 >/dev/null 2>&1 || fail "qemu-system-x86_64 is required"
command -v timeout >/dev/null 2>&1 || fail "timeout is required"
mkdir -p "$LOG_DIR"
rm -f "$SERIAL_LOG" "$CONSOLE_LOG"
: > "$SERIAL_LOG"
: > "$CONSOLE_LOG"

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
        -nographic \
        -serial "file:$SERIAL_LOG" \
        -monitor none \
        -no-reboot > "$CONSOLE_LOG" 2>&1
QEMU_STATUS=$?
set -e

BOOT_MARKER='Reached target .*Multi-User System|Debian GNU/Linux.*login:'
if grep -Eiq "$BOOT_MARKER" "$SERIAL_LOG" "$CONSOLE_LOG"; then
    printf '%s\n' "QEMU boot smoke test passed (system reached a login-capable state)."
    printf 'Serial log: %s\nConsole log: %s\n' "$SERIAL_LOG" "$CONSOLE_LOG"
    exit 0
fi

printf 'QEMU exited with status %s; boot marker not found.\n' "$QEMU_STATUS" >&2
for LOG in "$CONSOLE_LOG" "$SERIAL_LOG"; do
    printf '\n--- %s (last 100 lines) ---\n' "$LOG" >&2
    tail -n 100 "$LOG" >&2 || true
done
fail "QEMU boot smoke test failed; inspect both captured logs"
