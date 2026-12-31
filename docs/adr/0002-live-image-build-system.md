# ADR-0002: Initial live image build system

- **Status:** Accepted for the bootstrap prototype
- **Date:** 2026-12-31
- **Decision owners:** SmithOS maintainers

## Context

SmithOS needs a repeatable way to assemble a Debian-derived bootable image. The first engineering objective is a small, auditable base image that can be built in automation and boot-tested before desktop customisation or agent services are introduced.

The project has selected Debian Stable as its upstream. As of this ADR, Debian 13 "Trixie" is the current stable release. The Debian Live project maintains `live-build`, a configuration-driven tool for creating Debian-based live images. The package is available in Trixie.

## Decision

1. Use Debian 13 "Trixie" as the initial bootstrap suite, pinned by codename rather than the moving alias `stable`.
2. Use Debian `live-build` for the first bootable live-image prototype.
3. Keep the build configuration declarative and version-controlled. Package lists, hooks, includes, and build scripts must be reviewable in Git.
4. Start validation on `amd64` as the first build target. Treat this as sequencing, not a permanent restriction on SmithOS platform support.
5. Add `arm64` after the amd64 pipeline is reproducible and passes the same boot smoke tests. Keep architecture-specific settings isolated.
6. Do not add Agent OS, Agent Smith, cloud agents, or privileged AI services to the first base image.
7. Do not claim reproducible builds until independent builds have been compared and the expected reproducibility criteria are documented and met.

## Why live-build

- It is maintained by the Debian Live project and is designed to build Debian-based live systems from a configuration directory.
- It provides an explicit staged build process: bootstrap, chroot customisation, optional installer components, and binary image generation.
- It allows SmithOS to own its configuration and integration while reusing Debian's base system and live boot infrastructure.

## Consequences

### Positive

- SmithOS can begin with a small, inspectable configuration rather than a bespoke image assembler.
- Build configuration can be tested and reviewed independently from runtime services.
- The first artifact can be boot-tested in a virtual machine before installation media is designed.

### Trade-offs and risks

- `live-build` is a live-image tool, not a complete enterprise OS release-management platform.
- Installer UX, disk layout, secure boot signing, firmware policy, update channels, package repository, and image promotion remain separate decisions.
- Build output can vary due to timestamps, repository state, package updates, and toolchain versions. Those inputs must be recorded and controlled.
- Debian Stable has a finite support window. SmithOS LTS policy must define how supported SmithOS releases track Debian security support and successor releases.

## Initial acceptance criteria

- A clean checkout contains all inputs required to invoke the build.
- The build explicitly targets Trixie and amd64.
- The resulting image boots in a documented virtual-machine profile.
- The image contains no Agent Smith or Agent OS runtime components.
- Build logs and a manifest of suite, architecture, package selections, and tool versions are retained.
- The project makes no reproducibility claim until two clean builds have been compared.

## Revisit when

- A persistent installed-system image or cloud image becomes the primary artifact.
- The project needs multi-architecture builds beyond amd64 and arm64.
- `live-build` cannot meet documented installer, signing, or reproducibility requirements.
- Debian 14 "Forky" becomes stable and the project evaluates its next supported base.

## References

- Debian release information: https://www.debian.org/releases/
- Debian Trixie package information for live-build: https://packages.debian.org/trixie/live-build
- Debian live-build manual: https://live-team.pages.debian.net/live-manual/
- Debian live-build man page: https://manpages.debian.org/trixie/live-build/live-build.7.en.html
