# Cross-Platform Delivery Strategy

- **Document:** SMITHOS-PLAT-001
- **Version:** 0.1.0
- **Status:** Proposed baseline; framework and implementation decisions pending

## 1. Objective

Deliver a coherent SmithOS experience on Linux, Windows, macOS, Android, and the web without pretending that these environments expose the same operating-system capabilities.

The product is one ecosystem with multiple clients and deployment targets. It is not five independently designed products and it is not a plan to replace the host operating systems on non-Linux devices.

## 2. Platform roles

| Platform | Primary product role | Local integration |
|---|---|---|
| SmithOS Linux | Native OS and full local platform | SmithOS Core, Agent OS services, desktop client |
| Windows | Desktop access to SmithOS and supported local capabilities | User-consented Windows APIs and optional companion service |
| macOS | Desktop access to SmithOS and supported local capabilities | User-consented macOS APIs and optional companion service |
| Android | Mobile access, notifications, capture and approved device capabilities | Android application sandbox and runtime permissions |
| Web | Universal browser client and enterprise administration | Browser APIs; privileged actions delegated to trusted services |

## 3. Shared platform architecture

The ecosystem should be organized into four layers:

1. **Experience layer:** Native desktop/mobile shells and browser application. Each shell follows its host platform's interaction, accessibility, lifecycle, and distribution conventions.
2. **Shared client layer:** Reusable product logic for session handling, task state, API clients, synchronization, feature discovery, and client-side validation.
3. **Service/API layer:** Versioned APIs for Agent Smith, Agent OS, identity, synchronization, model routing, and enterprise management.
4. **Trusted execution layer:** Agent OS services and approved connectors that authenticate requests, enforce policy, isolate workloads, execute tools, validate results, and emit audit events.

The shared client layer is not an authorization boundary. All security-sensitive decisions are repeated and enforced by trusted services.

## 4. Platform-specific security rules

### Linux

Agent OS may run as managed user-space services. Access to system operations is mediated by a narrow privileged broker, explicit authorization, deterministic policy, and audit records.

### Windows and macOS

Desktop applications operate with the logged-in user's permissions. Optional local companion services must have a narrow IPC contract, explicit installation and consent, least privilege, and independent update/signing controls. No client receives administrator/root authority by default.

### Android

The mobile application operates within Android's application sandbox. Background work, notifications, file access, microphone/camera, accessibility, and device integrations are subject to Android permissions and lifecycle restrictions. The product must not depend on unrestricted background execution.

### Web

The browser client is an untrusted client. Secrets with broad authority must not be embedded in browser bundles or persistent browser storage. Sensitive actions require server-side authorization and, where appropriate, fresh user confirmation. Browser APIs are used only when supported and permissioned.

## 5. API and compatibility requirements

- Define versioned, documented API contracts before building multiple clients against a service.
- Authenticate every client and derive identity from trusted authentication/session context, never from client-supplied role fields.
- Authorize every operation at the service boundary.
- Use capability discovery rather than assuming every platform supports every feature.
- Provide explicit API compatibility ranges and deprecation windows.
- Make retries, timeouts, cancellation, idempotency, and offline behaviour explicit.
- Validate all inputs and outputs; treat model output and retrieved content as untrusted.
- Keep audit generation in trusted services, not client applications.
- Support tenant isolation and deployment-specific service endpoints.

## 6. Build, test, and release requirements

Each product surface has an independent build and release pipeline.

| Surface | Minimum validation categories |
|---|---|
| Linux | Image construction, boot smoke test, package integrity, upgrade/recovery, hardware matrix |
| Windows | Build/package validation, signing, install/update/uninstall, permission and integration tests |
| macOS | Build/package validation, signing/notarization as applicable, install/update/uninstall, permission tests |
| Android | Build/signing, supported API-level matrix, permission/lifecycle tests, install/update tests |
| Web | Type/build checks, browser compatibility, accessibility, security headers, authentication/session tests, end-to-end tests |
| Shared services/contracts | Schema validation, authorization tests, isolation tests, compatibility tests, audit verification |

A green Linux workflow is not evidence that the other platform clients work. Each platform's release is gated by its own test evidence and signed artifacts.

## 7. Recommended delivery sequence

1. Stabilize the Linux bootstrap image and establish repeatable build and boot evidence.
2. Finalize Agent OS service contracts, identity, authorization, governance, and audit semantics.
3. Define the shared client/API boundary and capability-discovery model.
4. Build a thin vertical slice of Agent Smith across Linux and web using the versioned APIs.
5. Add Windows and macOS desktop clients with explicit host integrations.
6. Add Android client workflows, accounting for mobile lifecycle and permission constraints.
7. Expand feature coverage, enterprise management, offline support, accessibility, localization, and release automation.

This sequence is a risk-reduction proposal, not a promise that all client work must wait until every Linux feature is complete. Independent client prototypes may proceed once their API and security boundaries are stable.

## 8. Decisions intentionally left open

The following should be decided through separate ADRs after requirements and prototype evidence are available:

- Native UI frameworks for desktop, Android, and web.
- Shared-language/runtime strategy and code-sharing boundaries.
- Whether Windows/macOS need local companion services and which capabilities justify them.
- Android minimum supported API level and distribution channels.
- Browser support matrix and web hosting topology.
- Authentication flows, device enrollment, and credential storage per platform.
- Signing, notarization, store submission, update channels, and rollback strategy.
- Telemetry, diagnostics, privacy controls, and data residency.

No framework or language is selected by this document.
