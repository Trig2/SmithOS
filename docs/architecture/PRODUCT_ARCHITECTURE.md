# SmithOS Product Architecture

- **Document:** SMITHOS-ARCH-001
- **Version:** 0.2.0
- **Status:** Baseline; detailed platform designs pending

## 1. Product definition

SmithOS is a cross-platform computing ecosystem built around a native, independently engineered Linux distribution and a shared platform for governed AI agents. It delivers experiences on Linux, Windows, macOS, Android, and the web, with on-premises, cloud-managed, and hybrid deployment models.

SmithOS is not a single replacement operating system installed identically on every device. Linux is the platform on which SmithOS controls the operating-system foundation. On Windows, macOS, and Android, SmithOS is delivered through native applications and permission-bounded integrations with the host operating system. The web experience runs in supported browsers.

## 2. Architecture principles

- The Linux operating system remains usable when AI services are unavailable.
- Cross-platform experiences share contracts and core business logic where practical, while respecting native platform conventions and security models.
- Privileged operations are mediated by trusted services and deterministic policy.
- Agent and system privilege domains are isolated.
- Components have explicit ownership and versioned interfaces.
- Upstream technologies are reused where practical.
- Security, observability, recovery, accessibility, and lifecycle management are designed in from the start.
- No client application is assumed to possess system-level authority merely because it is part of the SmithOS ecosystem.

## 3. Product surfaces

| Surface | Delivery model | Authority boundary |
|---|---|---|
| SmithOS Linux | Native distribution, system services and desktop | Full control of SmithOS-managed system components, subject to local policy |
| Windows | Native desktop application and approved host integrations | Windows user/session permissions and explicitly granted capabilities |
| macOS | Native desktop application and approved host integrations | macOS permissions, entitlements and user/session boundaries |
| Android | Native mobile application and approved Android integrations | Android application sandbox and runtime permissions |
| Web | Browser application and management console | Browser sandbox; server-side authority remains on trusted services |

The Windows, macOS, Android and web products are first-class clients in the ecosystem, not Linux distributions and not privileged Agent OS daemons. Feature parity is capability-based: a feature is offered only where the platform exposes a safe, supported mechanism.

## 4. Logical architecture

### 4.1 Hardware and Linux foundation

Hardware enablement, Linux kernel, boot chain, device management, filesystems, networking, and process/runtime primitives. Debian Stable is the initial upstream foundation (ADR-0001).

### 4.2 SmithOS Core

Distribution integration and essential operating-system capabilities: image construction, package repositories, system configuration, installer, update/recovery, system services, desktop integration, and logging.

### 4.3 Cross-platform client foundation

A shared client foundation provides common product logic, API contracts, authentication flows, synchronization, feature flags, telemetry policy, and release/version compatibility. Platform-specific shells and adapters provide native UI, secure credential storage, notifications, deep links, background execution, file access, accessibility, and operating-system integrations.

The shared foundation must not erase platform differences or bypass host security controls. Native platform capabilities are accessed through narrow adapters and explicit user/admin consent. Web clients use browser-supported APIs and do not assume access to local operating-system services.

### 4.4 Security and identity

Authentication, authorization, local policy enforcement, secrets handling, system hardening, application isolation, cryptographic trust, and audit events. The selected mandatory access-control and sandbox technologies remain subject to ADRs.

### 4.5 Agent OS

A governed agent environment, implemented initially as isolated user-space services on SmithOS Linux and as trusted service capabilities in supported managed deployments.

| Subsystem | Responsibility |
|---|---|
| Scheduler | Agent lifecycle, workload queues, concurrency and resource limits |
| Context | Context assembly, provenance, scope and budget management |
| Memory | Governed retrieval and retention of agent knowledge |
| Storage | State, artifacts, checkpoints and recovery |
| Tools | Tool registration, schemas, execution and result validation |
| Access | Agent identity, authentication and authorization |
| Governance | Deterministic policy evaluation, approvals and audit integration |
| Observability | Traces, metrics, logs and execution records |

Governance and observability are cross-cutting services. They must not rely on an LLM to enforce security decisions.

On Windows, macOS, and Android, a SmithOS client may use a local companion/connector only where the host platform permits it. Otherwise, agent execution and privileged capabilities remain on a trusted SmithOS device or managed service. The browser client is never treated as a trusted local runtime.

### 4.6 Agent Smith

The flagship intelligence and orchestration platform. It consumes Agent OS interfaces for planning, model routing, task execution, skills, multimodal interaction, and user experience. Agent Smith is not the privileged system authority and must not own Agent OS policy enforcement.

Agent Smith presents a consistent identity and task experience across Linux, Windows, macOS, Android, and web, while adapting available capabilities to each platform.

### 4.7 Enterprise management

Device enrollment, fleet inventory, configuration and policy distribution, update orchestration, identity integration, reporting, and administrative audit. Management covers SmithOS devices and supported client deployments. Local devices must retain enforceable policy and safe operation during management-plane outages.

## 5. Trust and execution model

Model output and retrieved content are untrusted. Agent requests pass through a controlled sequence:

1. Parse the request and construct a typed task.
2. Resolve agent identity and authorized context.
3. Produce a structured plan and declared tool requirements.
4. Validate schemas and evaluate deterministic policy.
5. Obtain user or administrator approval where required.
6. Execute in an appropriately isolated environment.
7. Validate results and record provenance.
8. Emit audit events and report the outcome.

No model-generated text is directly executed as a privileged command. High-impact and destructive actions require explicit authorization and additional safeguards. Client-supplied identity or role claims are never accepted as proof of authority.

## 6. Deployment models

- **On-premises:** Customer-controlled identity, model serving, repositories, management, and audit infrastructure.
- **Cloud-managed:** Centralized fleet and policy management with local enforcement.
- **Hybrid:** Customer-selectable placement of inference, management, storage, and update services.

The same product APIs should support deployment-specific service placement without making clients trust arbitrary model or management-plane responses. Offline and disconnected operation requirements must be specified per capability.

## 7. Compatibility and release engineering

The product uses independently versioned contracts for Agent OS services, cloud APIs, and client/server compatibility. Client releases must declare supported API ranges and degrade safely when a capability is unavailable. Security-sensitive protocol changes require explicit compatibility and migration plans.

Each platform has its own build, signing, packaging, distribution, update, and release gates. Linux image validation does not validate Windows, macOS, Android, or web releases. Each surface requires platform-appropriate automated tests and release evidence.

SmithOS follows an LTS product strategy. Exact cadence and support duration are not yet committed. Each release must publish its supported platforms and versions, architectures, upstream baseline, support dates, security policy, upgrade path, and known limitations.

Release artifacts must be signed and traceable to controlled source and build inputs. Update recovery and rollback behaviour must be tested before production release.

## 8. Open decisions

The following require individual ADRs before production implementation:

- Exact Debian release and architecture targets.
- Bootloader, installer, initramfs, and image format.
- Desktop environment and display stack.
- Kernel, firmware, and hardware enablement policy.
- Package repository and update/recovery design.
- Mandatory access control and sandboxing.
- System daemon API and privilege model.
- Agent OS service protocols and persistence backend.
- Model gateway and local inference support.
- Enterprise enrollment, identity, and management protocol.
- Cross-platform UI framework and shared-code boundaries.
- Windows/macOS local connector permissions and packaging.
- Android minimum supported version, background execution and permission model.
- Web application hosting, browser support, and security model.
- Client release channels, signing identities, and store distribution.
- Logging, metrics, tracing, and audit retention.
- Licensing and distribution obligations.

## 9. Non-goals for the initial foundation

- Replacing the Linux kernel with a custom kernel architecture.
- Shipping SmithOS as a replacement operating system for Windows, macOS, or Android.
- Giving an AI agent unrestricted root or administrator access.
- Assuming browser code can access privileged local services.
- Forcing identical feature parity where host operating systems expose different capabilities.
- Building a custom desktop environment before evaluating mature options.
- Claiming compliance certification or broad hardware certification without evidence.
- Committing to support periods beyond demonstrated engineering capacity.


## 21. Certificate authentication profile enforcement

Certificate authentication applies the same complete SmithOS leaf-profile checks
used at issuance. A registry entry is not sufficient on its own: the presented
certificate must have the exact device subject, device URI and device-ID
extension, the expected key binding and issuer, and the complete non-CA
client-auth extension profile. Unexpected extensions, CA-capable key usage,
or altered extension criticality are rejected before a device identity is
returned. This protects the authentication boundary if persisted certificate
state is corrupted or modified outside the normal issuance path.


## 22. Issuer CA validity enforcement

The configured self-signed issuer must have critical CA basic constraints and
critical key usage permitting certificate signing, and must be within its
validity interval when the authority is constructed. Issuance and certificate
authentication re-check the current issuer certificate and validity interval,
so an expired or not-yet-valid CA cannot continue signing or authenticating
device certificates merely because the authority process was started earlier.

## 23. Strict reference root CA profile

The initial single-root reference implementation accepts only a self-signed,
currently valid CA with critical Basic Constraints (CA=true, path length zero)
and critical Key Usage limited to digital signature, certificate signing and
CRL signing. Unexpected extensions and broader key usages are rejected. This
intentionally narrow profile avoids silently treating a general-purpose CA
certificate as an approved SmithOS device issuer; intermediate CA hierarchies
and external PKI profiles require a separately designed chain-validation model.
