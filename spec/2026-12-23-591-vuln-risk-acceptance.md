---
status: approved
issue: 591
intent: intent/2026-12-23-591-vuln-risk-acceptance.md
---

# Spec: Vulnerability risk acceptance and `.snyk` import

## Design

Base: `fix/588-exposure-api` (PR #616).

A vulnerability acceptance is a `control_exceptions` row with `vuln_id <> ''`.
Migration `0049_exception_vuln_scope.sql` adds `vuln_id` and `package_purl`
(`''` = not set), `environment_id` (NULL = any) and a partial index. The table
already has RLS and grants.

The row is read by the create and list handlers (`pkg/api/exceptions.go`), the
exposure query (`pkg/api/exposure.go:123`), the change gate
(`pkg/api/change_gate.go:114`), which must skip it, and the audit pack
(`pkg/api/audit_pack.go:46-48`), which must show its scope.

### Decisions

- **D1 No feature switch.** Nothing changes until an admin creates or imports an
  acceptance; then only the new `accepted` fields change. Nothing enforces on it
  before #594.
- **D2 Gate and audit pack.** The change gate reads only `vuln_id = ''`. This
  matters: a custom control may be keyed `vulnerability`. The audit pack keeps
  vulnerability rows and adds `vuln_id`, `package_purl`, `environment_id`.
- **D3 Create.** With `vuln_id`: `control_key` defaults to `vulnerability`, any
  other value is 400; `approved_by` is required; `vuln_id` is at most 128 bytes.
  `package_purl` or `environment_id` without `vuln_id` is 400, so a control
  waiver never looks scoped. `environment_id` must be an environment of the
  caller's org, else 400. Expiry rules are unchanged.
- **D4 Package scope.** A purl without version, qualifiers or subpath; anything
  else is 400, so nothing is silently widened. `/@` is stored as `/%40`.
  Findings are compared after removing `?...`, `#...` and `@version`.
- **D5 Package match.** An item (artifact, package name, vulnerability) matches
  a package scope when its findings carry at least one purl and every purl they
  carry is that one. Findings without a purl (Snyk) do not block. A mix of
  purls stays unaccepted.
- **D6 Vulnerability match.** `vuln_id` equals, case-sensitively, the
  `vuln_id` or an alias of any finding in the item.
- **D7 Per environment.** Each exposure entry has its own `accepted`. The item
  is `accepted` when every running entry is; with no running entry, only when an
  acceptance without an environment matches. An item accepted in staging and
  running in production is not accepted. `accepted_by` lists the ids of every
  active acceptance that covers any part of the item, so it can be non-empty
  while `accepted` is `false`.
- **D8 Filter.** `accepted=true|false`. With `environment`, `tier` or `running`
  it applies to the same exposure entry as they do (#588 D6); alone it applies
  to the item.
- **D9 Active** means `NOT revoked AND expires_at > now()`, evaluated per
  request. Nothing is cached. Events and alerts are unchanged.
- **D10 Snyk import.** `POST /api/v1/exceptions/import/snyk`, Admin, body at
  most 1 MiB, `approved_by` required, `reason_prefix` optional. One row per id
  and path, any package, any environment, in one transaction. A path other than
  `*` gets the reason prefix `[path: ...]` and a warning. Skipped with a reason:
  no `expires`, `expires` not RFC3339 or not in the future, no `reason`, an id
  over 128 bytes, a NUL byte. No expiry or reason is invented.
- **D11 Re-import.** An entry identical to an existing row (id, reason, expiry,
  unscoped), revoked or not, is skipped as `already imported`. So a revoke is
  not undone by a pipeline that imports the file again.
- **D12 Surfaces.** The existing `fides exception` command gains `--vuln`,
  `--package`, `--env` and `import-snyk` (the issue says `exceptions`; the
  command is singular). `fides exposure --accepted` and MCP `get_exposure` take
  the filter. List rows add `vuln_id`, `package_purl`, `environment_id`,
  `environment_name`. There is no get-by-id route and none is added.
  `go.yaml.in/yaml/v3` moves from indirect to direct.

## Alternatives rejected

- VEX statements with an expiry: VEX means "not affected"; this is "affected".
- A new table: it would copy expiry, approver and revoke.
- Keeping accepted findings out of the list: it hides exposure.
- One `accepted` per item from any matching environment: staging would mark
  production as handled.
- Turning a Snyk path into a package scope: the path does not name a purl.
- `ON DELETE SET NULL` for `environment_id`: deleting an environment would widen
  its acceptance to all environments. `CASCADE` removes it instead.

## Risks

- **Downgrade.** An older binary reads vulnerability rows as waivers for the
  control key `vulnerability`. Revoke them before rolling back. The same applies
  to old pods during a rolling deploy, only if such a control exists.
- A `.snyk` path ignore becomes an acceptance for every package with that id.
  The import warns. This follows the issue.
- `approved_by` is free text from an admin, as for control waivers today.
- Environment deletion removes its acceptances, and their record with them.
- #589 also edits `pkg/api/exposure.go`: the second to merge resolves it.

## Verification

- O1: `TestIntegrationVulnException` (create, validation, foreign environment).
- O2: `TestIntegrationVulnException` (expired, revoked, package, environment,
  alias, filter).
- O3: `TestIntegrationVulnExceptionDoesNotWaiveControls`.
- O4: `TestIntegrationImportSnyk` and the parser unit test.
- O5: CLI and MCP request tests, `npm run build`, docs parity, markdownlint.
