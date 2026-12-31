# Contributing to SmithOS

SmithOS is at an early engineering-foundation stage. Contributions should be focused, documented, and consistent with the product architecture.

## Before contributing

1. Read the [Product Architecture](docs/architecture/PRODUCT_ARCHITECTURE.md).
2. Read the [Engineering Charter](docs/engineering/ENGINEERING_CHARTER.md).
3. Check existing issues and discussions before starting substantial work.
4. For architectural changes, propose an Architecture Decision Record (ADR).

## Changes

- Keep pull requests focused on one logical change.
- Explain the problem, approach, alternatives, and testing performed.
- Add or update tests for behaviour changes.
- Update documentation when interfaces, configuration, or operational behaviour change.
- Do not include secrets, credentials, private keys, generated artifacts, or personal data.
- Do not introduce new dependencies without explaining their purpose, maintenance status, and license.

## Security-sensitive work

Do not disclose vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md).

## Review standard

A change may be merged only after its scope, correctness, security implications, tests, and documentation have been reviewed. Passing CI alone is not sufficient for security-sensitive or release-critical changes.
