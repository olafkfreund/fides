---
status: approved
issue: 586
author: olafkfreund
---

# Intent: Mark which environments are production

## Problem

Fides cannot tell a production environment from a test one. The
`environments` table (`schema.sql:166-176`) has a `type` column, but that is
the runtime (docker, k8s, ecs, lambda, cloud-run, azure-apps, s3, server; see
`cmd/cli/environment.go:23`), not the lifecycle stage. Nothing else marks
production either. The free-form `tags` column (`schema.sql:409`) has no
agreed key.

The Exposure roadmap (#580, Stage 3) needs a reliable production marker.
Remediation SLAs (#588) and the exposure view (#593) will rank findings
higher when the affected environment is production. Guessing the stage from
`type`, the name or a tag would be wrong often enough to undermine both.

## Proposed outcome

- **O1.** An environment has an explicit `tier`: `production`, `staging`,
  `dev`, or unset. The database rejects any other value.
- **O2.** An admin can set and change the tier through the environment
  create and update API, the `fides env` CLI and the portal Environments
  page.
- **O3.** Environment list and get responses, the CLI output and the MCP
  `list_environments` output show the tier.
- **O4.** Existing environments stay unset after the upgrade. Nothing is
  inferred, and a re-registration that does not name a tier keeps the stored
  one.
- **O5.** The OpenAPI document and the CLI reference describe the field.

## Affected users and systems

- `pkg/db/migrations/` (one new migration) and the `environments` table on
  every tenant.
- `pkg/api/environment_handlers.go` (create, get, update, list, audit
  export) and `pkg/api/swagger.go`.
- `cmd/cli` (`fides env create`, a new `fides env set-tier`), and
  `docs/cli-reference.md` with its `web/` copy.
- `portal/src/app/(portal)/environments/page.tsx`.
- Callers that need no change: the MCP server, which passes the list
  response through (`cmd/mcp/main.go:511-519`), the Kubernetes reporter
  bootstrap and the Terraform provider, which do not send `tier`, so their
  re-registrations keep the stored value.
- sarc-aws: the migration runs on the next deploy, at server start.

## Constraints

- Additive and non-breaking: a nullable column, no default value and no
  backfill. Requests that omit `tier` behave exactly as today.
- Never derive the tier from `type`, the name or tags.
- Tenant isolation through the existing `org_id` scoping and RLS on
  `environments`. No new table, so no change to `schema-rls.sql`.
- Do not edit `schema.sql` or `0001_init.sql` (a test keeps them
  byte-identical). The migration is idempotent.
- No consumer reads the tier in this issue; #588 and #593 do.

## Open questions

None. The owner approved the design (the roadmap's Stage 3, via the lead):
see the spec's D1-D4.
