# Agent OS v1 contract schemas

This directory contains the first transport-neutral JSON Schema baseline for Agent OS contracts.

## Files

- `common.schema.json`: shared identifiers and trace context.
- `action-envelope.schema.json`: the untrusted request envelope for an operation with effects.
- `audit-event.schema.json`: the minimum structured event envelope for security-relevant decisions and actions.

## Contract rules

1. These schemas validate data shape; they do not authenticate a caller or authorize an operation.
2. Caller, tenant, and workload identity must be derived from the authenticated local IPC/session context. Never accept a client-supplied identity claim as proof.
3. The operation-specific `arguments` object must be validated against the registered operation schema before policy evaluation and execution.
4. Unknown fields are rejected. Schema validation must be bounded by payload size, nesting depth, and processing time.
5. A schema-valid request is not necessarily permitted. Access and Governance remain independent mandatory checks.
6. Changes that break consumers require a new major contract version. Additive changes still require compatibility review.
7. Audit records must be emitted by trusted services, not accepted as authoritative merely because a client submits a structurally valid event.

## Deliberate omissions

Transport, IPC framing, authentication handshake, policy language, operation catalogue, cryptographic audit sealing, and storage format remain open and require their own ADRs. These files do not define a privileged shell or arbitrary host-command operation.

## Validation

The files are standard JSON Schema Draft 2020-12 documents. The repository test suite exercises both accepted and rejected examples:

```sh
python3 -m pip install jsonschema
python3 tests/contracts/agentos/v1/validate.py
```

The validator checks the schema documents themselves, enforces the declared `date-time` format, resolves the shared definitions, and runs every `valid-*.json` / `invalid-*.json` fixture. CI installs the distribution-provided `python3-jsonschema` package and runs the same command.

Passing fixtures demonstrates structural conformance only. It does not authenticate identities, evaluate policy, establish audit provenance, or prove that an operation is safe to execute.
