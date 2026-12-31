#!/bin/sh
# Verify the generated ISO and its recorded SHA-256 checksum.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
IMAGE=${1:-"$REPO_ROOT/dist/smithos-live-amd64.iso"}
CHECKSUM_FILE="$(dirname -- "$IMAGE")/$(basename -- "$IMAGE").sha256"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[ -f "$IMAGE" ] || fail "image not found: $IMAGE"
[ -s "$IMAGE" ] || fail "image is empty: $IMAGE"
[ -f "$CHECKSUM_FILE" ] || fail "checksum file not found: $CHECKSUM_FILE"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"
command -v file >/dev/null 2>&1 || fail "file is required"

IMAGE_TYPE=$(file -b "$IMAGE")
printf 'Artifact type: %s\n' "$IMAGE_TYPE"
printf '%s\n' "$IMAGE_TYPE" | grep -Eiq 'ISO 9660|DOS/MBR boot sector' ||
    fail "artifact does not look like a hybrid ISO image"

(
    cd "$(dirname -- "$IMAGE")"
    sha256sum --check "$(basename -- "$CHECKSUM_FILE")"
)
printf 'Size: '
du -h "$IMAGE" | awk '{print $1}'
printf '%s\n' "Artifact verification passed. This does not prove the image boots."
