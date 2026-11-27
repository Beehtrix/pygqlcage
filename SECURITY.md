# Security policy

## Supported versions

Security fixes are applied to the latest released 1.x version.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub Security Advisories:

https://github.com/draarivpatel-ui/pygqlcage/security/advisories/new

Do not open a public issue for a vulnerability that is not already public.
Report it through the repository owner's private security channel or GitHub
private vulnerability reporting when enabled.

Include a minimal GraphQL document or HTTP JSON payload that demonstrates the
issue, the affected version, the policy used, whether the payload is raw text
or a decoded object, and the observed `PYGQLCAGE_*` code. Do not include real
credentials, production tokens, private user data, or proprietary schemas.

## Security model

`pygqlcage` is designed to run before schema validation and resolver execution.
It bounds parser work and rejects query shapes associated with denial of
service, fragment expansion bombs, alias amplification, introspection exposure,
and HTTP batch brute force. It is not a schema validator and does not decide
whether a field is authorized for a particular caller.

Findings with high or critical severity make an audit unsafe. If findings are
truncated by `max_findings`, a critical `PYGQLCAGE_MAX_FINDINGS` sentinel is
included and the result fails closed.

## Hardening notes

- Keep `allow_introspection=False` on public production endpoints.
- Keep batching disabled or small with `max_batch_size`.
- Treat internal presets as trusted-network policies, not public policies.
- Put byte limits at the reverse proxy as well as in this library.
- Use schema validation, authorization, query execution timeouts, and resolver
  cost accounting in addition to static query inspection.
