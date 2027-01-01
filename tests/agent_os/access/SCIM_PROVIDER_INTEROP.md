# SCIM provider interoperability smoke probe

This is an **opt-in live endpoint probe**, not a Microsoft Entra ID or Okta
connector and not a certification suite. The profile names identify the
identity-provider test tenant being exercised; the current probe sends the
same bounded SCIM 2.0 interoperability sequence for either profile.

## What it checks

- SCIM ServiceProviderConfig, Schemas, and ResourceTypes collection discovery, plus individual Schema and ResourceType reads.
- User create/read with `name.givenName`, `name.familyName`, and multiple `emails` values (work and home).
- User PATCH for `name.givenName` and the filtered path `emails[type eq "work"].value`; verifies the home address remains unchanged.
- User displayName PATCH and deactivation.
- Group create with a tenant-local User member, then Group read.
- Group membership removal and restoration through PATCH.
- Cleanup of only the resources created by that run, including cleanup after partial failure.

Each run uses random external IDs and usernames. The probe requires explicit
`--execute`, uses a dedicated SCIM bearer credential, refuses non-loopback
HTTP, refuses redirects, and never prints the credential. Run it only against
a disposable SmithOS tenant where the supplied credential is scoped to that
tenant. Cleanup failures are reported and require operator attention.

## Run against a dedicated test tenant

Set the endpoint to the mounted SCIM v2 root, for example
`https://smithos.example.test/scim/v2`, and export the provisioned SCIM token
through the environment. Do not commit credentials or place them in command
arguments.

```sh
export SMITHOS_SCIM_BASE_URL='https://smithos.example.test/scim/v2'
export SMITHOS_SCIM_TOKEN='sos_scim_<deployment-issued-secret>'
PYTHONPATH=tests/agent_os/access python3 tests/agent_os/access/scim_provider_smoke.py --profile entra --execute
PYTHONPATH=tests/agent_os/access python3 tests/agent_os/access/scim_provider_smoke.py --profile okta --execute
```

The two commands should be run against separate provider-managed test tenants
when validating each provider. Configure each provider's SCIM provisioning
application to target the SmithOS endpoint independently; this probe itself
does not configure Entra ID or Okta and does not prove that either provider
will generate these requests in production.

## Provider compatibility gate

Review [SCIM provider compatibility](../../../docs/integrations/SCIM_PROVIDER_COMPATIBILITY.md)
before configuring a provider. The probe now sends and verifies `name.givenName`, `name.familyName`, and
multiple `emails` values, then updates the given name and selected work email
through PATCH while checking that the home email is preserved. These are
SmithOS-directed endpoint checks; they do not prove that a provider emits the
same requests or mappings. These fields are accepted when supplied but are not
mandatory on every User create/replace request. No real Okta tenant has been
validated; the `okta` probe profile label is not proof of compatibility.

## Current limitations

- No live provider tenant has been exercised by CI.
- No vendor-specific attribute mapping, group-push configuration, retry policy,
  deprovisioning schedule, or provider-specific PATCH behavior is certified.
- The probe covers a small, deterministic SCIM request sequence. It does not
  test concurrency, rate limits, provider retry/backoff, pagination at scale,
  or long-running reconciliation.
- Never use a production tenant or production user data for this probe.
