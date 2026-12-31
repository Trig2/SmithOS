# ADR-0001: Select Debian Stable as the initial upstream foundation

- **Status:** Accepted
- **Date:** 2026-12-31
- **Decision owners:** SmithOS project maintainers

## Context

SmithOS requires a maintainable Linux foundation for a universal, enterprise-oriented distribution with on-premises and cloud-managed deployment options, hybrid AI capabilities, and an LTS support model.

The project must balance hardware support, security maintenance, packaging maturity, upstream stability, release engineering effort, and the ability to maintain an independently branded distribution.

## Decision

Use **Debian Stable** as the initial upstream distribution foundation.

SmithOS will integrate and customize Debian through controlled packages, configuration, build tooling, installer and image engineering, and independently maintained platform services.

The project will not maintain a broad kernel or userspace fork by default. Any downstream patch or fork must have a documented requirement, owner, upstreaming assessment, security impact, and maintenance plan.

## Consequences

### Positive

- Mature package ecosystem and dependency tooling.
- Stable release baseline suitable for controlled enterprise maintenance.
- Broad hardware and software ecosystem.
- Clear separation between upstream Debian components and SmithOS-owned components.
- Reduced need to reinvent foundational operating-system services.

### Costs and risks

- SmithOS inherits upstream release and security-maintenance schedules.
- Hardware enablement and desktop experience may require additional integration.
- The project must maintain its own image build, qualification, update, and support processes.
- LTS commitments must be aligned with actual upstream coverage and project maintenance capacity.

## Constraints and follow-up

1. Select and pin the exact Debian Stable release and architecture targets before producing release images.
2. Define the kernel and firmware policy, including non-free firmware requirements where applicable.
3. Define package repository, signing, provenance, and reproducible-build strategy.
4. Establish a security-update and end-of-life policy consistent with upstream support.
5. Evaluate installer, desktop, and transactional-update options through separate ADRs.

## Reconsideration

Revisit this decision if Debian's lifecycle, hardware support, licensing constraints, or maintenance model no longer meets SmithOS requirements.
