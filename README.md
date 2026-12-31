# SmithOS

**Enterprise AI-native Linux operating system**

SmithOS is an independently engineered Linux distribution designed for universal computing, enterprise deployment, and governed AI integration.

## Product direction

- **Market:** Universal
- **Deployment:** On-premises and cloud-managed
- **AI control:** Hybrid local and cloud inference
- **Support:** Long-term support (LTS)
- **Distribution strategy:** Independently engineered distribution built on mature upstream components
- **Initial upstream foundation:** Debian Stable

## Architecture principles

1. The operating system remains usable when AI services are unavailable.
2. AI agents never receive unrestricted privileged access.
3. Security policy is enforced by trusted system components, not model output.
4. Components communicate through documented, versioned interfaces.
5. Builds and releases must be reproducible, verifiable, and traceable.
6. Upstream components are preferred unless a documented requirement justifies custom implementation.

## Major platform domains

- **SmithOS Core:** Linux distribution, boot, desktop, system services, packaging, and updates.
- **Agent OS:** Agent lifecycle, scheduling, context, memory, storage, tools, access control, governance, and observability.
- **Agent Smith:** Intelligence, planning, orchestration, model integration, and user-facing agent capabilities.
- **Enterprise:** Fleet management, identity integration, policy administration, and reporting.

## Repository status

This repository is at the initial engineering-foundation stage. The directories and components described in the architecture documentation are plans until implementation and validation are recorded.

## Documentation

- [Product architecture](docs/architecture/PRODUCT_ARCHITECTURE.md)
- [Engineering charter](docs/engineering/ENGINEERING_CHARTER.md)
- [Architecture decisions](docs/adr/0001-debian-stable-foundation.md)

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution expectations and [SECURITY.md](SECURITY.md) for vulnerability reporting.

No production-readiness, compliance-certification, or hardware-support claims are made at this stage.
