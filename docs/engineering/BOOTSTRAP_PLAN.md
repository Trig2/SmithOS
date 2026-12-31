# SmithOS Bootstrap Execution Plan

**Milestone:** SMITHOS-BOOTSTRAP-002  
**Phase:** Foundation  
**Status:** Initial build configuration and scripts implemented; image build and boot validation pending

## Objective

Create the first bootable SmithOS base image from Debian Stable using a repeatable, reviewable build pipeline. The image is a platform foundation—not yet an installable enterprise distribution and not yet an AI operating environment.

## Baseline

| Decision | Bootstrap value | Notes |
|---|---|---|
| Upstream | Debian 13 "Trixie" | Pin by codename, not `stable` |
| Image builder | Debian `live-build` | Initial live-image prototype |
| First build architecture | `amd64` | Sequencing choice; not a permanent support limit |
| Next architecture | `arm64` | Add after amd64 pipeline passes |
| Runtime desktop | Not selected | Keep first image minimal |
| Installer | Not selected | First prove bootable live image |
| Package repository | Not selected | Do not invent a production update channel |
| Firmware | Excluded from prototype | Revisit licensing and hardware-coverage trade-offs |
| AI runtime | Excluded | Base OS must operate without AI |

Debian 13.8 "Trixie" is the current stable point release as of 2026-12-31. Debian's published lifecycle currently lists full support through 2028-08-09 and LTS through 2030-06-30; SmithOS must not represent that as its own independent LTS commitment. See the [Debian release information](https://www.debian.org/releases/trixie/). The supporting build-system decision is recorded in [ADR-0002](../adr/0002-live-image-build-system.md).

## Repository implementation

```text
build/live/
  README.md
  auto/config
  config/package-lists/smithos-base.list.chroot
scripts/
  build-image.sh
  verify-image.sh
  test-image-qemu.sh
.gitignore
```

Generated files are kept out of Git:

- `.build/live-amd64/`: live-build work directory and logs
- `dist/`: ISO, checksum, and build manifest

## Implemented build configuration

- `auto/config` explicitly selects Trixie, amd64, hybrid ISO, no installer, and the main archive component.
- Firmware is excluded until the project makes a documented redistribution decision.
- Package recommendations are disabled to keep the initial image lean.
- The package list includes the kernel, Debian Live runtime, systemd integration, and basic diagnostic/network utilities.
- No desktop, Agent OS, Agent Smith, or cloud-management components are included.

## Build and validation commands

On an amd64 Debian Trixie host:

```sh
sudo apt update
sudo apt install live-build qemu-system-x86 coreutils file git sudo
sh scripts/build-image.sh
sh scripts/verify-image.sh
sh scripts/test-image-qemu.sh
```

The build script records the source commit, build-tool version, suite, architecture, timestamp, and artifact name. It creates a SHA-256 checksum. The QEMU test boots with a serial console and checks for the systemd multi-user target or a login prompt.

## Work sequence

### 1. Build host and toolchain — implemented, not yet exercised
- Document supported build-host environment.
- Install and record the Debian `live-build` version.
- Keep privileged build steps visible.
- Fail the build if live-build returns a non-zero status.

### 2. Minimal image configuration — implemented, pending live-build validation
- Pin suite to `trixie`.
- Set architecture to `amd64`.
- Use a minimal package selection.
- Keep firmware selection explicit.
- Avoid desktop, proprietary drivers, agent services, and custom kernel changes.

### 3. Build orchestration — implemented, pending execution
- Provide one documented entry point.
- Store output outside source-controlled configuration.
- Emit build metadata and SHA-256 checksum.
- Never embed secrets or credentials in image configuration.

### 4. Image validation — scripts implemented, tests pending
- Verify artifact presence, type, size, and checksum.
- Boot the image in QEMU using a documented machine profile.
- Confirm systemd reaches its multi-user target.
- Capture serial output and build logs.
- Treat a successful build as distinct from a successful boot test.

### 5. Release foundations — not started
Only after the image boots reliably:
- decide installer strategy and partitioning;
- decide firmware and Secure Boot signing policy;
- define package repository and signing-key lifecycle;
- design update, rollback, and recovery behavior;
- define image provenance, SBOM, and artifact retention;
- define LTS release cadence and support boundaries.

## Definition of done for this milestone

- [x] Build configuration is committed.
- [x] Build and verification entry points are documented.
- [ ] A clean build completes on the documented host.
- [ ] The output boots as an amd64 image.
- [ ] QEMU boot smoke test passes.
- [x] Build manifest and SHA-256 generation are implemented.
- [ ] No AI service is required for boot or core OS operation.
- [ ] Known limitations are documented.
- [x] No production, security-certification, or reproducibility claim is made.

## Explicit non-goals

- Production installer or disk partitioner.
- Desktop environment or branded user experience.
- Custom kernel or broad kernel patch set.
- Agent OS scheduler, memory, tool broker, or policy service implementation.
- Agent Smith model routing, chat UI, or autonomous operation.
- Fleet management, cloud control plane, or enterprise identity integration.

## Risks to resolve

1. **Firmware:** the prototype excludes firmware; physical hardware coverage will be limited.
2. **Reproducibility:** package repository state and build timestamps are not yet pinned to an immutable snapshot.
3. **Support lifecycle:** Debian's support window is not automatically equivalent to a SmithOS enterprise LTS promise.
4. **Architecture:** amd64-first is a delivery sequence; arm64 remains a planned target requiring real hardware and virtualisation tests.
5. **Installer:** a live image is not by itself a complete installed-system delivery path.
