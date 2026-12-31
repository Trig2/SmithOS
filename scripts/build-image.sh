#!/bin/sh
# Build the initial SmithOS Debian Live ISO.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
CONFIG_DIR="$REPO_ROOT/build/live"
BUILD_DIR="$REPO_ROOT/.build/live-amd64"
DIST_DIR="$REPO_ROOT/dist"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        exec sudo -- sh "$0" "$@"
    fi
    fail "live-build requires root; install sudo or run this script as root"
fi

[ -d "$CONFIG_DIR/auto" ] || fail "missing build configuration: $CONFIG_DIR/auto"
command -v lb >/dev/null 2>&1 || fail "live-build is not installed (install the Debian live-build package)"
command -v git >/dev/null 2>&1 || fail "git is required to record build provenance"
command -v dpkg >/dev/null 2>&1 || fail "dpkg is required to verify the build architecture"

case "$(dpkg --print-architecture)" in
    amd64) ;;
    *) fail "the first SmithOS image must be built on an amd64 Debian host" ;;
esac

mkdir -p "$REPO_ROOT/.build" "$DIST_DIR"
rm -rf -- "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
cp -a "$CONFIG_DIR/." "$BUILD_DIR/"

printf '%s\n' "==> Configuring SmithOS (Debian trixie / amd64)"
cd "$BUILD_DIR"

# live-build only auto-discovers auto/config when the file is executable.
# Invoke it explicitly so the repository configuration is applied even when
# the checkout or archive has lost the executable bit.
sh ./auto/config

# Refuse to build if live-build did not persist the requested release/arch.
[ -f config/bootstrap ] || fail "live-build did not create config/bootstrap"
grep -Eq '^LB_DISTRIBUTION="trixie"
printf '%s\n' "==> Building image; this can take a while"
if ! lb build > "$BUILD_DIR/build.log" 2>&1; then
    cat "$BUILD_DIR/build.log" >&2
    fail "live-build failed; see $BUILD_DIR/build.log"
fi
cat "$BUILD_DIR/build.log"

IMAGE=$(find "$BUILD_DIR" -maxdepth 2 -type f -name '*.iso' -print -quit)
[ -n "$IMAGE" ] || fail "live-build completed but no ISO artifact was found"

OUTPUT="$DIST_DIR/smithos-live-amd64.iso"
cp -- "$IMAGE" "$OUTPUT"
(
    cd "$DIST_DIR"
    sha256sum smithos-live-amd64.iso > smithos-live-amd64.iso.sha256
)

GIT_COMMIT=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || printf 'unknown')
LB_VERSION=$(lb --version 2>&1 | head -n 1 || true)
{
    printf 'product=SmithOS bootstrap live image\n'
    printf 'suite=trixie\n'
    printf 'architecture=amd64\n'
    printf 'image_builder=%s\n' "$LB_VERSION"
    printf 'git_commit=%s\n' "$GIT_COMMIT"
    printf 'built_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'artifact=%s\n' "$(basename "$OUTPUT")"
} > "$DIST_DIR/smithos-live-amd64.manifest"

printf '\n%s\n' "Build complete:"
printf '  Image:    %s\n' "$OUTPUT"
printf '  Checksum: %s\n' "$DIST_DIR/smithos-live-amd64.iso.sha256"
printf '  Manifest: %s\n' "$DIST_DIR/smithos-live-amd64.manifest"
printf '%s\n' "Next: run sh scripts/verify-image.sh and sh scripts/test-image-qemu.sh."
 config/bootstrap ||
    fail "live-build configuration is not pinned to Debian Trixie"
grep -Eq '^LB_ARCHITECTURES="amd64"
printf '%s\n' "==> Building image; this can take a while"
if ! lb build > "$BUILD_DIR/build.log" 2>&1; then
    cat "$BUILD_DIR/build.log" >&2
    fail "live-build failed; see $BUILD_DIR/build.log"
fi
cat "$BUILD_DIR/build.log"

IMAGE=$(find "$BUILD_DIR" -maxdepth 2 -type f -name '*.iso' -print -quit)
[ -n "$IMAGE" ] || fail "live-build completed but no ISO artifact was found"

OUTPUT="$DIST_DIR/smithos-live-amd64.iso"
cp -- "$IMAGE" "$OUTPUT"
(
    cd "$DIST_DIR"
    sha256sum smithos-live-amd64.iso > smithos-live-amd64.iso.sha256
)

GIT_COMMIT=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || printf 'unknown')
LB_VERSION=$(lb --version 2>&1 | head -n 1 || true)
{
    printf 'product=SmithOS bootstrap live image\n'
    printf 'suite=trixie\n'
    printf 'architecture=amd64\n'
    printf 'image_builder=%s\n' "$LB_VERSION"
    printf 'git_commit=%s\n' "$GIT_COMMIT"
    printf 'built_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'artifact=%s\n' "$(basename "$OUTPUT")"
} > "$DIST_DIR/smithos-live-amd64.manifest"

printf '\n%s\n' "Build complete:"
printf '  Image:    %s\n' "$OUTPUT"
printf '  Checksum: %s\n' "$DIST_DIR/smithos-live-amd64.iso.sha256"
printf '  Manifest: %s\n' "$DIST_DIR/smithos-live-amd64.manifest"
printf '%s\n' "Next: run sh scripts/verify-image.sh and sh scripts/test-image-qemu.sh."
 config/bootstrap ||
    fail "live-build configuration is not pinned to amd64"

printf '%s\n' "==> Building image; this can take a while"
if ! lb build > "$BUILD_DIR/build.log" 2>&1; then
    cat "$BUILD_DIR/build.log" >&2
    fail "live-build failed; see $BUILD_DIR/build.log"
fi
cat "$BUILD_DIR/build.log"

IMAGE=$(find "$BUILD_DIR" -maxdepth 2 -type f -name '*.iso' -print -quit)
[ -n "$IMAGE" ] || fail "live-build completed but no ISO artifact was found"

OUTPUT="$DIST_DIR/smithos-live-amd64.iso"
cp -- "$IMAGE" "$OUTPUT"
(
    cd "$DIST_DIR"
    sha256sum smithos-live-amd64.iso > smithos-live-amd64.iso.sha256
)

GIT_COMMIT=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || printf 'unknown')
LB_VERSION=$(lb --version 2>&1 | head -n 1 || true)
{
    printf 'product=SmithOS bootstrap live image\n'
    printf 'suite=trixie\n'
    printf 'architecture=amd64\n'
    printf 'image_builder=%s\n' "$LB_VERSION"
    printf 'git_commit=%s\n' "$GIT_COMMIT"
    printf 'built_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'artifact=%s\n' "$(basename "$OUTPUT")"
} > "$DIST_DIR/smithos-live-amd64.manifest"

printf '\n%s\n' "Build complete:"
printf '  Image:    %s\n' "$OUTPUT"
printf '  Checksum: %s\n' "$DIST_DIR/smithos-live-amd64.iso.sha256"
printf '  Manifest: %s\n' "$DIST_DIR/smithos-live-amd64.manifest"
printf '%s\n' "Next: run sh scripts/verify-image.sh and sh scripts/test-image-qemu.sh."
