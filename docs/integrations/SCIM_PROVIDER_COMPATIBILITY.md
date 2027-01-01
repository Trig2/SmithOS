# SCIM provider compatibility and conformance gates

**Status: experimental; no provider is certified.** The live smoke probe verifies selected
requests against a SmithOS SCIM endpoint. It is not evidence that Microsoft Entra ID
or Okta has successfully provisioned to SmithOS.

## Current capability boundary

| Capability | SmithOS implementation | Provider validation status |
|---|---|---|
| SCIM 2.0 discovery | ServiceProviderConfig, Schemas, ResourceTypes | Local contract tests only |
| User identity | `externalId`, `userName`, `displayName`, `active` | Local contract tests only |
| User lifecycle | Create, read, list/filter, PATCH, deactivate, delete | Local contract tests and opt-in endpoint probe |
| User profile schema | Persists and returns `name` (including `givenName` and `familyName`) and multi-valued `emails`; supports bounded PATCH updates | Local contract tests only; no Okta tenant validation |
| Groups | Create, read, list/filter, replace, PATCH membership, delete | Local contract tests and opt-in endpoint probe |
| Group-to-role mapping | Exact deployment-owned `displayName` → pre-created role ID mapping; unmapped groups are inert | Local contract tests only |
| SCIM Bulk, sorting, ETags | Not supported | Explicitly advertised as unsupported where applicable |
| Vendor-specific behavior | No Entra- or Okta-specific implementation | Not tested |

## Microsoft Entra ID

The current SmithOS data model covers a limited attribute subset that can be
mapped from Entra ID:

- User `userPrincipalName` → SCIM `userName`
- User `mailNickname` (or another stable deployment-selected value) → `externalId`
- User `displayName` → `displayName`
- User soft-delete state → `active`
- Group `objectId` → `externalId`
- Group `displayName` → `displayName`
- Group membership → `members`

These are candidate mappings, not a prevalidated Entra mapping template. The
exact mappings must be configured and reviewed in the tenant. Do not map
Entra-issued OAuth tokens by leaving the Secret Token blank: the current
SmithOS SCIM gateway authenticates a deployment-provisioned
`sos_scim_...` bearer credential and does not validate Entra-issued JWTs.
Supply the matching deployment-issued secret token through Entra's Secret
Token field.

Group synchronization is particularly sensitive: only exact, deployment-owned
group display-name mappings to pre-created SmithOS roles can grant roles.
Do not map arbitrary directory groups to privileged roles. Begin with a
non-privileged test role and a dedicated test tenant.

## Okta

**Do not claim Okta compatibility yet.** Okta's published SCIM server guidance
identifies `userName`, `name.givenName`, `name.familyName`, and `emails`
as required user attributes. SmithOS currently persists and returns only
`userName`, `displayName`, `externalId`, and `active`. The current
implementation does not satisfy that minimum profile, even though the User
resource supports PATCH and lifecycle operations.

Before a real Okta test, implement and test:

1. Persist and return `name.givenName` and `name.familyName`.
2. Persist and return the SCIM `emails` multi-valued attribute, with bounded
   validation and no accidental disclosure in logs.
3. Support the corresponding PATCH paths and any observed Okta request shape.
4. Advertise the supported attributes accurately from `/Schemas`.
5. Add fixtures for Okta's actual create, read, profile update, deactivate,
   group push and delete request/response sequences.
6. Run the opt-in probe against a dedicated Okta developer/test org and record
   the exact app template, mappings, logs, and outcomes.

Okta's HTTP Header authentication mode is the intended fit for the current
tenant-scoped bearer credential. Do not use Basic Auth or OAuth2 until those
authentication modes are implemented and tested.

## Real-provider acceptance gate

For each provider, keep a separate disposable provider tenant and SmithOS
tenant. Record:

- Provider edition/org type and integration template.
- SCIM base URL and credential provisioning/rotation procedure (never the
  secret itself).
- Exact attribute and group mappings.
- Connection test and discovery results.
- Create, read/match, profile update, group add/remove, deactivate and delete.
- Provider retry/backoff and reconciliation behavior after transient 429/5xx
  responses and a simulated endpoint outage.
- Tenant isolation, credential revocation and cleanup evidence.
- Provider logs and SmithOS audit correlation IDs, with personal data and
  bearer secrets redacted.

A successful local unit test or the SmithOS-directed smoke probe is not a
substitute for this acceptance gate. Do not use production tenants or real
employee records during initial validation.

## References

- [Microsoft Entra SCIM endpoint design and integration](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups)
- [Microsoft Entra provisioning behavior](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works)
- [Okta: Build your SCIM API service](https://developer.okta.com/docs/guides/scim-provisioning-integration-prepare/main/)
- [Okta: Configure SCIM provisioning for app integrations](https://help.okta.com/en-us/Content/topics/apps/apps_app_integration_wizard_scim.htm)
