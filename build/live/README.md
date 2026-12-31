# SmithOS live image build workspace

This directory contains the initial Debian Live configuration for the SmithOS bootstrap image.

## Current configuration

- Debian suite: `trixie` (Debian 13)
- Architecture: `amd64`
- Build tool: Debian `live-build`
- Image type: hybrid ISO
- Installer: not included
- Firmware: excluded pending a documented licensing and redistribution decision
- Desktop and AI services: not included

The explicit `lb config` arguments live in `auto/config`. The minimal package selection is in `config/package-lists/smithos-base.list.chroot`.

The BIOS ISOLINUX menu is overlaid at `config/bootloaders/isolinux/isolinux.cfg`. Its five-second timeout is intentional: the upstream live-build default is zero (wait indefinitely), which makes unattended QEMU boot smoke tests stall at the boot menu.

## Build

From the repository root on an amd64 Debian Trixie build host:

```sh
sudo apt update
sudo apt install live-build qemu-system-x86 coreutils file git sudo
sh scripts/build-image.sh
sh scripts/verify-image.sh
sh scripts/test-image-qemu.sh
```

The build script elevates the `live-build` invocation through sudo when necessary. It recreates only the repository's `.build/live-amd64` working directory. Generated artifacts are written to `dist/`, which is excluded from Git.

QEMU uses software emulation and may take several minutes. Set `SMITHOS_QEMU_TIMEOUT=360` to extend the boot-test timeout.

## Outputs

- `dist/smithos-live-amd64.iso`
- `dist/smithos-live-amd64.iso.sha256`
- `dist/smithos-live-amd64.manifest`
- `.build/live-amd64/build.log`
- `.build/qemu-boot.log`

## Limitations

This is a bootstrap live image, not an installer or a supported enterprise release. Firmware is intentionally excluded, so some physical network and wireless hardware may not work. The build uses the current Trixie package archive; it is not yet pinned to an immutable snapshot. No reproducibility claim is made until independent builds are compared.

Do not place secrets, machine-specific state, downloaded binary blobs, or generated image artifacts in this source directory.
