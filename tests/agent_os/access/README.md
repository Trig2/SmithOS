# Access Service tests

Run from the repository root:

```sh
PYTHONPATH=agent-os/access python3 -m unittest discover -s tests/agent_os/access -v
```

For the opt-in live SCIM endpoint probe and its safety requirements, see [SCIM provider interoperability](SCIM_PROVIDER_INTEROP.md). The live probe is not run in CI and requires a disposable dedicated tenant.

Provider compatibility limits and the real-provider acceptance gate are documented in [SCIM provider compatibility](../../../docs/integrations/SCIM_PROVIDER_COMPATIBILITY.md).
