# SmithOS live image build workspace

This directory is reserved for the first Debian Live configuration.

## Current status

No build configuration or image artifact has been added yet. The implementation decision is recorded in [ADR-0002](../../docs/adr/0002-live-image-build-system.md), and the execution gates are in [the bootstrap plan](../../docs/engineering/BOOTSTRAP_PLAN.md).

## Intended first target

- Debian suite: `trixie`
- Architecture: `amd64`
- Build tool: Debian `live-build`
- Artifact: bootable live image for virtual-machine smoke testing

## Planned configuration

The next implementation increment will add:

- `auto/config`: deterministic, explicit `lb config` invocation;
- `config/package-lists/`: minimal package selection;
- `config/hooks/`: narrowly scoped, auditable build hooks only when required;
- `config/includes.chroot/`: static files installed into the image, if any.

Do not place secrets, machine-specific state, downloaded binary blobs, or generated image artifacts in this directory.

## Build policy

- Pin the Debian suite by codename.
- Record the exact `live-build` version and build inputs.
- Keep package selections minimal.
- Review every hook as executable build-time code.
- Do not claim an image works until it has been boot-tested.
- Do not commit generated ISOs or filesystem images to Git.
