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

From the repository root, install the test-only dependency and run:

```sh
python3 -m pip install -r requirements-test.txt
python3 scripts/test-agentos-contracts.py
```

The test runner checks each schema against Draft 2020-12 and evaluates positive and negative fixtures with format checking enabled. The fixtures cover valid action and audit envelopes, unknown fields, missing required fields, malformed trace context, malformed resource targets, invalid timestamps, unknown event types, and incomplete audit actors.

Schema validation is only a structural gate. It does not test IPC authentication, authorization policy, deadline enforcement at runtime, audit authenticity, or operation-specific argument schemas.
