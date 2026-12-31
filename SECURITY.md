# Security Policy

## Project status

SmithOS is under active early-stage development. It is not currently represented as a production-ready or certified operating system.

## Reporting a vulnerability

Please do not publish exploitable vulnerability details in public issues.

Use GitHub's private vulnerability reporting feature for this repository if enabled. If it is unavailable, contact the repository maintainers privately through a verified GitHub contact channel and include:

- A concise description and affected component.
- Reproduction steps or proof of concept.
- Potential impact.
- Any known mitigation.

Do not include real credentials, customer data, or unrelated personal information.

## Handling

Maintainers should acknowledge reports, assess severity and affected versions, coordinate remediation, and publish an advisory when appropriate. Response-time commitments will be established when the project has a staffed security-maintenance process.

## Security expectations

- Never commit secrets or signing keys.
- Treat model output, tool input, retrieved documents, and network data as untrusted.
- Enforce least privilege and validate all privileged requests.
- Sign and verify release artifacts before distribution.
