# SmithOS Product Architecture

- **Document:** SMITHOS-ARCH-001
- **Version:** 0.1.0
- **Status:** Baseline; detailed design pending

## 1. Product definition

SmithOS is an independently engineered, enterprise-oriented Linux distribution with a native platform for governed AI agents. It targets universal computing workloads and supports on-premises, cloud-managed, and hybrid deployments.

## 2. Architecture principles

- Operating-system availability must not depend on AI availability.
- Privileged operations are mediated by trusted services and deterministic policy.
- Agent and system privilege domains are isolated.
- Components have explicit ownership and versioned interfaces.
- Upstream technologies are reused where practical.
- Security, observability, recovery, and lifecycle management are designed in from the start.

## 3. Logical architecture

### 3.1 Hardware and Linux foundation

Hardware enablement, Linux kernel, boot chain, device management, filesystems, networking, and process/runtime primitives. Debian Stable is the initial upstream foundation (ADR-0001).

### 3.2 SmithOS Core

Distribution integration and essential operating-system capabilities: image construction, package repositories, system configuration, installer, update/recovery, system services, desktop integration, and logging.

### 3.3 Security and identity

Authentication, authorization, local policy enforcement, secrets handling, system hardening, application isolation, cryptographic trust, and audit events. The selected mandatory access-control and sandbox technologies remain subject to ADRs.

### 3.4 Agent OS

A system-level agent environment, implemented initially as isolated user-space services rather than kernel modifications.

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

### 3.5 Agent Smith

The flagship intelligence and orchestration platform. It consumes Agent OS interfaces for planning, model routing, task execution, skills, multimodal interaction, and user experience. Agent Smith is not the privileged system authority and must not own Agent OS policy enforcement.

### 3.6 Enterprise management

Device enrollment, fleet inventory, configuration and policy distribution, update orchestration, identity integration, reporting, and administrative audit. Local devices must retain enforceable policy and safe operation during management-plane outages.

## 4. Trust and execution model

Model output and retrieved content are untrusted. Agent requests pass through a controlled sequence:

1. Parse the request and construct a typed task.
2. Resolve agent identity and authorized context.
3. Produce a structured plan and declared tool requirements.
4. Validate schemas and evaluate deterministic policy.
5. Obtain user or administrator approval where required.
6. Execute in an appropriately isolated environment.
7. Validate results and record provenance.
8. Emit audit events and report the outcome.

No model-generated text is directly executed as a privileged command. High-impact and destructive actions require explicit authorization and additional safeguards.

## 5. Deployment models

- **On-premises:** Customer-controlled identity, model serving, repositories, management, and audit infrastructure.
- **Cloud-managed:** Centralized fleet and policy management with local enforcement.
- **Hybrid:** Customer-selectable placement of inference, management, storage, and update services.

Offline and disconnected operation requirements must be specified per capability.

## 6. Lifecycle and release engineering

SmithOS follows an LTS product strategy. Exact cadence and support duration are not yet committed. Each release must publish its supported architectures, upstream baseline, support dates, security policy, upgrade path, and known limitations.

Release artifacts must be signed and traceable to controlled source and build inputs. Update recovery and rollback behaviour must be tested before production release.

## 7. Open decisions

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
- Logging, metrics, tracing, and audit retention.
- Licensing and distribution obligations.

## 8. Non-goals for the initial foundation

- Replacing the Linux kernel with a custom kernel architecture.
- Giving an AI agent unrestricted root access.
- Building a custom desktop environment before evaluating mature options.
- Claiming compliance certification or broad hardware certification without evidence.
- Committing to support periods beyond demonstrated engineering capacity.
