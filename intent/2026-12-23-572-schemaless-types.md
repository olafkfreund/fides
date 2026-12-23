---
status: approved
issue: 572
author: olafkfreund
---

# Intent: Schema-less attestation types no longer count as compliant

## Problem

When an attestation is reported, `evaluateAttestationTypeCompliance`
(`pkg/api/attestation_schema.go:306-328`) looks up the tenant's
`attestation_types` row for its `type_name`:

- **No row** (`:314-316`): the attestation is compliant.
- **A row with no JSON Schema and no jq rules** (`checkAttestationType`,
  `:330-345`): the attestation is compliant too.

So the server accepts any payload of an unknown type as passing evidence.
The verdict is stored in `attestations.is_compliant`, and every gate trusts
it:

| Reader | What it decides from `is_compliant` |
|---|---|
| `pkg/api/change_gate.go:19-20` | whether a control's required type is met on a trail |
| `pkg/api/compliance_handlers.go:48` | the compliance answer for a trail or digest |
| `pkg/admission/checker.go:48` | admit or deny an image at the admission webhook |

Even the CLI's own normalized evidence is affected. `fides attest junit`
posts `{"compliant": false, …}` for a failing test run. Unless an
administrator has registered a `junit` type with a rule, the server still
stores it as compliant.

## Proposed outcome

- **O1.** A tenant administrator can turn on a per-tenant setting,
  `strict_attestation_schemas`, which is off by default. While it is on, an
  attestation reported through `POST /api/v1/attestations` whose type has
  no JSON Schema and no jq rules is stored as non-compliant. Its validation
  error names the type that has no schema.
- **O2.** While the setting is off, every verdict is exactly what it is
  today.
- **O3.** Before turning the setting on, any authenticated role, Viewer
  included, can read a report. It lists the schema-less types in use and, for each, the trails
  and controls whose verdict would change.
- **O4.** Turning the setting on never fails the server's own evidence:
  segregation of duties, flag changes, ServiceNow changes, branch
  protection, CRA submissions and provider provenance.
- **O5.** Stored verdicts are never rewritten. The setting applies to
  attestations recorded after it is turned on.

## Affected users and systems

- `pkg/api` ingest (`ingest_handlers.go:203`), a new tenant settings
  endpoint, a new report endpoint, and their tests.
- A new migration with a tenant-scoped table under RLS.
- `fides attestation-type` in the CLI (the report subcommand).
- `pkg/api/swagger.go`, `docs/UPGRADING.md`, `docs/cli-reference.md` and
  `docs/features.md`, plus the `web/` copies of the last two.
- Tenants on sarc-aws: nothing changes until an Admin turns the setting on.

## Constraints

- Breaking only behind the default-off switch, with a report-first stage.
- No rewrite of stored attestations, which are hash-chained evidence.
- The setting is per tenant, and RLS-scoped like the other `tenant_*`
  settings.
- It depends on #569 (PR #596), which defines the reserved server-only
  type set this change exempts.

## Open questions

None. The owner approved the lead's recommendations (D1–D5 in the spec).
