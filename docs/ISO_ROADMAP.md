# SmithOS ISO roadmap

## Scope

Phase 4 (Application Runtime and Execution Environment) is paused. ISO work
is developed on the separate `iso/foundation` branch so the runtime work
remains available without being represented as complete.

SmithOS is intended to become an independent Linux distribution. It will
own its release engineering, system configuration, installation experience,
desktop integration, branding, and operating-system policy while reusing
trusted upstream Linux and Debian components.

## Initial technical baseline

| Area | Initial choice |
| --- | --- |
| Base userspace | Debian 13 (trixie) |
| Architecture | amd64 / x86_64 |
| Kernel | Debian Linux kernel package |
| Init | systemd |
| Initramfs | Debian initramfs-tools initially |
| Boot | GRUB, UEFI and legacy BIOS |
| Image | Debian live-build hybrid ISO |
| Package format | Debian packages |
| Installer | Not included in the bootstrap milestone |
| Desktop | Deferred; SmithOS desktop direction remains to be designed |

The Debian package ecosystem is a bootstrap substrate, not the final identity
of SmithOS. Avoid Ubuntu-specific runtime assumptions and avoid forking the
kernel or core userspace without a concrete requirement.

## Milestones

### ISO-1: Reproducible bootstrap configuration
- Create a dedicated ISO branch and build configuration.
- Define a minimal amd64 hybrid live image.
- Document build prerequisites and clean-build procedure.
- Validate configuration and generated image on a supported build host.

### ISO-2: SmithOS system package
- Define Debian packaging for the daemon, broker, execution guard, service
  units, D-Bus policy, Polkit policy, and required runtime dependencies.
- Install files into standard filesystem locations.
- Enable only services that are safe and correctly configured by default.
- Add package build and installation tests.

### ISO-3: Boot and first-boot integration
- Establish boot splash and SmithOS identity.
- Configure locale, networking, users, logging, and system services.
- Ensure the live environment has a deliberate, secure default user model.

### ISO-4: Desktop environment
- Select and integrate the graphical stack.
- Define SmithOS session startup, display manager, shell, settings, and
  accessibility behavior.
- Integrate the per-session broker only after session startup is verified.

### ISO-5: Installer
- Choose an installation framework and define its threat model.
- Implement disk discovery, partitioning, encryption options, bootloader
  installation, rollback/error handling, and first-boot setup.
- Never perform destructive disk operations without explicit user consent.

### ISO-6: Release engineering
- Reproducible builds, package/version pinning, provenance, SBOM, checksums,
  signing, update channels, recovery media, and hardware/VM test matrix.

## Completion criteria

A milestone is complete only when its artifacts build, tests pass, and
documented runtime behavior is verified. A generated ISO is not considered
bootable until it has been tested in virtual firmware (UEFI and BIOS as
supported). A release is not production-ready until package provenance,
update security, signing, and installation recovery are covered.
