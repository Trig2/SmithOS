# SmithOS Engineering Charter

- **Document:** SMITHOS-ENG-001
- **Version:** 0.1.0
- **Status:** Initial baseline

## Mission

Build a dependable, secure, maintainable Linux distribution and governed agent platform suitable for enterprise evaluation and eventual long-term support.

## Engineering commitments

1. **Inspect before changing:** understand existing code, upstream behaviour, interfaces, and operational impact.
2. **Security by design:** define trust boundaries, least privilege, threat models, and secure defaults.
3. **Reliability first:** AI and management services must fail independently without disabling essential local operating-system functions.
4. **No implicit privilege:** all privileged actions require authenticated, authorized, validated requests.
5. **Upstream discipline:** prefer upstream components; document downstream patches and maintainers.
6. **Reproducibility:** pin build inputs and preserve provenance for release artifacts.
7. **Testability:** requirements must map to automated or documented verification.
8. **Traceability:** significant changes link to requirements, issues, ADRs, and release notes.
9. **Maintainability:** every subsystem has an owner, interface, lifecycle, and operational documentation.
10. **Honest claims:** do not claim production readiness, compliance, performance, or hardware support without test evidence.

## Definition of done

A change is complete only when:

- Its scope and acceptance criteria are clear.
- Code and configuration have been reviewed.
- Relevant automated tests pass.
- Security and failure implications have been considered.
- Documentation and migration notes are updated.
- Dependencies and licenses have been reviewed where changed.
- The change is reproducible and traceable.

## Change classes

- **Documentation:** reviewed for correctness and consistency.
- **Normal implementation:** tests and code review required.
- **Security-sensitive:** threat analysis and security review required.
- **Release-critical:** integration, recovery, signing, and release qualification required.

## Repository workflow

- Use focused branches and small, reviewable commits.
- Do not commit generated build output, secrets, private keys, credentials, or customer data.
- Pin dependencies and avoid unreviewed remote build scripts.
- Protect release branches and require CI before merge when branch protection is available.
- Record significant architecture changes as ADRs.

## Quality gates

The project will progressively introduce formatting, static analysis, unit and integration tests, dependency and vulnerability scanning, SBOM generation, build provenance, artifact signing, and release verification. A gate must not be represented as active until implemented and tested.

## Ownership

Each subsystem must have a designated maintainer before it becomes a production dependency. Until maintainers are assigned, changes to architecture and security boundaries require project-level review.
