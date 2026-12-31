# SmithOS Bootstrap Execution Plan

**Milestone:** SMITHOS-BOOTSTRAP-002  
**Phase:** Foundation  
**Status:** Planned; no image has been built yet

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
| AI runtime | Excluded | Base OS must operate without AI |

The current Debian Stable release and build-tool availability were checked against Debian's release and package information on 2026-12-31. The supporting build-system decision is recorded in [ADR-0002](../adr/0002-live-image-build-system.md).

## Proposed repository layout

```text
build/
  live/
    README.md
    auto/
      config
    config/
      package-lists/
      hooks/
      includes.chroot/
scripts/
  build-image.sh
  verify-image.sh
docs/
  adr/
  architecture/
  engineering/
tests/
  image/
```

This is a target layout, not a claim that all directories or scripts already exist. Add only files required by the next tested increment.

## Work sequence

### 1. Build host and toolchain
- Document supported build-host environment.
- Install and record the Debian `live-build` version.
- Require clean working tree and explicit build parameters.
- Keep privileged build steps visible; do not run arbitrary build scripts as root without review.

### 2. Minimal image configuration
- Pin suite to `trixie`.
- Set architecture to `amd64`.
- Use a minimal package selection.
- Keep firmware selection explicit and documented.
- Avoid desktop, proprietary drivers, agent services, and custom kernel changes in the first image.

### 3. Build orchestration
- Provide one documented entry point.
- Fail fast on missing dependencies or invalid configuration.
- Store output outside source-controlled configuration where practical.
- Emit build metadata: Git commit, suite, architecture, package list, build-tool version, and build timestamp.
- Never embed secrets or credentials in image configuration.

### 4. Image validation
- Verify artifact type, size, and checksum.
- Boot the image in QEMU using a documented machine profile.
- Confirm kernel reaches userspace and systemd reaches its expected target.
- Capture serial/console output and test logs.
- Treat a successful build as distinct from a successful boot test.

### 5. Release foundations
Only after the image boots reliably:
- decide installer strategy and partitioning;
- decide firmware and Secure Boot signing policy;
- define package repository and signing-key lifecycle;
- design update, rollback, and recovery behavior;
- define image provenance, SBOM, and artifact retention;
- define LTS release cadence and support boundaries.

## Definition of done for this milestone

- [ ] Build configuration is committed and documented.
- [ ] A clean build completes on the documented host.
- [ ] The output is a bootable amd64 image.
- [ ] QEMU boot smoke test passes.
- [ ] Build manifest and SHA-256 checksum are produced.
- [ ] No AI service is required for boot or core OS operation.
- [ ] Known limitations are documented.
- [ ] No production, security-certification, or reproducibility claim is made without evidence.

## Explicit non-goals

- Production installer or disk partitioner.
- Desktop environment or branded user experience.
- Custom kernel or broad kernel patch set.
- Agent OS scheduler, memory, tool broker, or policy service implementation.
- Agent Smith model routing, chat UI, or autonomous operation.
- Fleet management, cloud control plane, or enterprise identity integration.

## Risks to resolve

1. **Firmware:** choose a defensible default and document redistribution/licensing implications.
2. **Reproducibility:** control package repository snapshots, timestamps, and build dependencies before making claims.
3. **Support lifecycle:** Debian's support window is not automatically equivalent to a SmithOS enterprise LTS promise.
4. **Architecture:** amd64-first is a delivery sequence; arm64 remains a planned target requiring real hardware and virtualisation tests.
5. **Installer:** a live image is not by itself a complete installed-system delivery path.
