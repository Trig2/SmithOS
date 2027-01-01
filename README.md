# SmithOS

**Cross-platform AI computing ecosystem, anchored by a native Linux distribution**

SmithOS is an independently engineered computing platform for universal workloads, enterprise deployment, and governed AI integration. It combines a native Linux distribution with first-class clients for Windows, macOS, Android, and the web.

## Product direction

- **Market:** Universal
- **Deployment:** On-premises and cloud-managed
- **AI control:** Hybrid local and cloud inference
- **Support:** Long-term support (LTS)
- **Distribution strategy:** Independently engineered Linux distribution built on mature upstream components, with cross-platform applications
- **Initial Linux foundation:** Debian Stable
- **Product surfaces:** Linux, Windows, macOS, Android, and web

## Product domains

- **SmithOS Core:** Native Linux distribution, boot, desktop, system services, packaging, updates, and recovery.
- **Agent OS:** Governed agent runtime and services: lifecycle, scheduling, context, memory, storage, tools, access control, governance, and observability.
- **Agent Smith:** Intelligence, planning, orchestration, model integration, and consistent user-facing assistant experience across all supported clients.
- **Cross-platform clients:** Native Windows, macOS, and Android applications plus a browser-based web application.
- **Enterprise:** Fleet management, identity integration, policy administration, deployment, and reporting.

Windows, macOS, Android, and web clients are not separate SmithOS operating systems. They integrate with their host environments through explicit permissions and platform-specific adapters. Capabilities are exposed according to each platform's security model.

## Architecture principles

1. The Linux operating system remains usable when AI services are unavailable.
2. AI agents never receive unrestricted privileged access.
3. Security policy is enforced by trusted system components, not model output.
4. Cross-platform clients use documented, versioned contracts.
5. Platform-specific permissions and security boundaries are respected.
6. Builds and releases must be reproducible, verifiable, and traceable.
7. Upstream components are preferred unless a documented requirement justifies custom implementation.

## Repository status

This repository is at the initial engineering-foundation stage. The directories and components described in the architecture documentation are plans until implementation and validation are recorded. The Linux live-image bootstrap is the first engineering milestone; it does not yet represent the complete cross-platform product.

## Documentation

- [Product architecture](docs/architecture/PRODUCT_ARCHITECTURE.md)
- [Engineering charter](docs/engineering/ENGINEERING_CHARTER.md)
- [Architecture decisions](docs/adr/0001-debian-stable-foundation.md)

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution expectations and [SECURITY.md](SECURITY.md) for vulnerability reporting.

No production-readiness, compliance-certification, or hardware-support claims are made at this stage.
