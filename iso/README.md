# SmithOS ISO build

This directory contains the live-build configuration for the first SmithOS
bootable image.

## Initial image target

- Base: Debian 13 (trixie)
- Architecture: amd64
- Firmware/boot: GRUB for UEFI and legacy BIOS
- Image: hybrid ISO
- Init: systemd
- Initial userspace: minimal bootable console system

This is the bootstrap image, not the finished SmithOS desktop or installer.
The SmithOS backend, graphical session, installer, branding assets, and
release signing are integrated in later milestones. Do not describe this
image as a complete operating-system release until those gates are met.

## Build host

Use a Debian 13 amd64 build host or a compatible Debian environment with
working amd64 package repositories. Install the build tools:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends \
  live-build debootstrap xorriso squashfs-tools \
  dosfstools mtools
```

## Build

Run live-build as root from this directory:

```sh
cd iso
sudo chmod +x auto/config
sudo lb config
sudo lb build
```

The resulting ISO is produced under `iso/live-image-amd64.hybrid.iso`.
The build host needs network access to the configured Debian mirrors.

To remove generated build state before a clean rebuild:

```sh
sudo lb clean --purge
sudo lb config
sudo lb build
```

## Validation

Before treating an image as usable, verify its checksum and boot it in a
UEFI virtual machine. Also test legacy BIOS boot where supported. A successful
live-build command alone is not evidence that the image boots correctly.

## Design constraints

- Keep the ISO build separate from the Phase 4 application-runtime branch.
- Do not embed developer credentials, signing keys, or machine-specific state.
- Pinning, package provenance, reproducible-build checks, SBOM generation,
  and signed release artifacts are required before production releases.
- Add the SmithOS backend as a versioned Debian package; do not compile the
  entire source tree ad hoc inside the live filesystem build.
