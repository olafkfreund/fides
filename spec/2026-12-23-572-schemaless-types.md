---
status: approved
issue: 572
intent: intent/2026-12-23-572-schemaless-types.md
---

# Spec: Schema-less attestation types no longer count as compliant

## Design

### Decisions (owner-approved, from the lead's recommendations)

- **D1: a per-tenant setting, `strict_attestation_schemas`, off by
  default.** It is stored the way the other tenant settings are: in its own
  `tenant_<feature>_settings` table, one row per org, read and written by a
  `GET`/`POST /api/v1/tenant/<feature>` pair. `tenant_slack_settings` with
  `pkg/api/slack_config.go` and `server.go:153-154` is the model.
  - **Schema-less** means that nothing checks the payload: the tenant has
    no `attestation_types` row for the type name, or the row has no JSON
    Schema (not even an oversize one) and no jq rules.
  - A type with jq rules but no schema is **not** schema-less. Its rules
    already decide the verdict, and a one-line rule such as
    `.compliant == true` is the cheapest way to cover the CLI's normalized
    types (`junit`, `trivy`, …).
  - When the setting is on, a schema-less attestation reported through
    `POST /api/v1/attestations` is stored with `is_compliant = false`. It
    carries one validation error:
    `{"code":"schema_missing","message":"no JSON Schema or jq rules are registered for attestation type \"<type>\""}`.
  - An empty `type_name` is schema-less as well. The message then names
    `""`.
- **D2: report first.** `GET /api/v1/attestation-types/schemaless` is
  read-only and open to any authenticated role (Viewer, Auditor, Writer,
  Admin), like the other tenant `GET`s. It returns the current setting and
  one entry per schema-less type in use, excluding exempt types (D3):

  ```json
  {"strict_attestation_schemas": false,
   "types": [{"type_name": "junit", "registered": false,
              "attestations": 12, "compliant_attestations": 10,
              "trail_count": 4, "trails": ["<uuid>", "…"],
              "controls": ["CC8.1"]}]}
  ```

  - `trails` holds up to 50 ids of trails that have at least one
    *compliant* attestation of the type, ordered by id. `trail_count` is the
    full count. These are the trails whose verdict for the type turns to
    failed once such evidence is re-reported under the setting.
  - `controls` holds the keys of non-archived controls whose
    `required_types` include the type: the controls whose verdict would
    change.
  - The CLI gets `fides attestation-type schemaless`, a natural home next
    to `list`/`get` (`cmd/cli/attestation_types.go:27-78`).
  - **No MCP tool.** `cmd/mcp/read_only_test.go:46` requires every tool to
    be classified, and the docs list the tool count. That is not trivial,
    so it is left out by the owner's "only if trivial" rule.
- **D3: server-written types are exempt, structurally.** The strict check
  runs only in the ingest handler (`pkg/api/ingest_handlers.go:203`), not
  inside `evaluateAttestationTypeCompliance`. The server's own writers call
  that function or set the verdict themselves, so they are never touched:
  - `flags.go:98`, `servicenow_handlers.go:220` and `cra_filings.go:263`
    call it;
  - `sod.go:195`, `branch_protection.go:82` and `attest_fetch.go:185` set
    the verdict themselves.
  - This is the smaller of the two options: no schemas to write, ship and
    keep in step with the payloads. With #569 (PR #596) merged, ingest
    already refuses the reserved set (`segregation-of-duties`,
    `flag.changed`, `servicenow-change`, `branch-protection`,
    `cra.submission`), so no client can post them.
  - The report excludes the same reserved set through #569's
    `isReservedAttestationType`, so it does not list evidence that the flag
    cannot change.
  - `code.authorship` is exempt as well. Ingest evaluates it with a
    built-in, fail-closed check (`ingest_handlers.go:214-224`), so it is not
    unchecked evidence. One helper, `strictSchemaExempt(t)`, is used by both
    ingest and the report.
- **D4: new attestations only.** The setting is read inside the ingest
  transaction, next to the type lookup, so it applies to attestations
  recorded after it commits. Stored rows and their hash chain are never
  rewritten. Every reader keeps reading the stored `is_compliant`:
  - **The change gate** groups a trail's attestations by type and takes
    `bool_and(is_compliant)` (`change_gate.go:19-20`). An old compliant
    schema-less attestation keeps a trail passing until a new attestation of
    that type lands on the same trail. One new strict failure then fails the
    type.
  - New builds create new trails, so the gate is strict from the first
    build after the flip.
  - **The compliance API and admission** read the same column, with the
    same effect.
- **D5: docs.**
  - `docs/UPGRADING.md` gets a new top section.
  - `pkg/api/swagger.go` documents the report and the settings pair.
  - `docs/cli-reference.md` gets the CLI line, and `docs/features.md` a
    paragraph. Both have `web/` copies, kept in sync.

### Storage

Migration `pkg/db/migrations/0035_tenant_attestation_settings.sql` (the lead
renumbers it at merge if another team takes 0035):

```sql
CREATE TABLE IF NOT EXISTS tenant_attestation_settings (
    org_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    strict_attestation_schemas BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

RLS and grants follow the newest migrations, which enable it in the
migration itself (`0032_cra_cases.sql:107-127`):

- `ENABLE` and `FORCE ROW LEVEL SECURITY`;
- a `tenant_isolation` policy on
  `org_id = NULLIF(current_setting('app.current_org', true), '')::uuid`;
- `GRANT SELECT, INSERT, UPDATE … TO fides_app` when that role exists.

`schema.sql` and `0001_init.sql` stay untouched; they must stay
byte-identical. A missing row means off.

### Endpoints

- `GET /api/v1/tenant/attestation-settings` (any role):
  `{"strict_attestation_schemas": <bool>}`.
- `POST /api/v1/tenant/attestation-settings`
  (`withMutationRole(auth.RoleAdmin, …)`):
  - body `{"strict_attestation_schemas": <bool>}`, where the key is
    required (400 if absent);
  - an upsert on `org_id`, then 200 with the stored value;
  - one `log.Printf` line names the org and the new value.
- `GET /api/v1/attestation-types/schemaless`, as in D2. Go's `ServeMux`
  routes the literal segment ahead of `/attestation-types/{id}`.

## Alternatives rejected

- **Ship JSON Schemas for the server-written types** (the other D3
  option). It is larger, couples server code to schema files, and
  re-validates evidence the server built itself.
- **Put the check inside `evaluateAttestationTypeCompliance`.** It is
  shared with the server writers, so each would need its own exemption.
- **Treat jq-only types as schema-less.** That fails tenants whose rules
  already check the payload, for no gain in trust.
- **An env var instead of a tenant setting.** The owner chose per-tenant
  (D1), and an env var would flip every tenant at once.
- **Re-evaluate stored attestations when the flag flips.** That would
  rewrite hash-chained evidence (D4).
- **A column on `organizations`.** It is smaller, but it breaks the
  `tenant_*_settings` convention the owner asked to follow (D1).
- **A CLI or portal toggle for the setting.** Nobody asked for one. The
  API pair is documented in `UPGRADING.md`.

## Risks

- **Tenants who flip it without reading the report** fail their CI
  evidence from the next report on. The report and `UPGRADING.md` exist for
  this. Turning it off restores today's behaviour for new reports.
- **The report scans the tenant's attestations.** One grouped query per
  report, admin-time only, with the trail list capped at 50 per type.
- **Over-reporting `slsa-provenance`.** Rows that `attest fetch` writes
  have that type too, and the flag never changes them. Clients also post
  `slsa-provenance`, so it cannot be exempted by name. The report may list
  it, which errs on the safe side; `UPGRADING.md` says so.
- **Dependency on #569.** `isReservedAttestationType` exists only once PR
  #596 merges. The lead merges #569 first (order 1 of 7) and rebases this
  branch before Phase B starts.
- **The `UPGRADING.md` top section conflicts** with #569's section. The
  lead resolves the conflict at merge.
- **Hosts.** Only the migration runs on deploy. Nothing changes behaviour
  until an Admin sets the flag.

## Verification

- O1: `TestIntegrationStrictAttestationSchemas` through the real router.
  With the flag on, an unknown type, a registered type with neither schema
  nor rules, and an empty `type_name` are each stored non-compliant with
  `schema_missing`. A jq-only type and a schema type with a valid payload
  stay compliant. Red before the ingest change.
- O2: the same test with the flag off and with no settings row: verdicts as
  today. The existing `TestAttestationSchemaLifecycleIntegration` passes
  unchanged.
- O3: `TestIntegrationSchemalessReport`: entries, counts, the trail cap,
  controls, the exclusion of exempt types, read by a Viewer, and tenant
  isolation. A CLI unit test checks that the subcommand calls the path.
- O4: with the flag on, `POST /api/v1/flags/changed` stores a compliant
  `flag.changed` attestation, and `code.authorship` with a reviewer stays
  compliant.
- O5: an attestation recorded before the flip keeps `is_compliant = true`
  after it, and the change gate for its trail is unchanged.
- Repo gates: build, vet, `go test -p 1 ./...`, the CI integration
  command, gosec, the OpenAPI tests and `scripts/check-docs-web-parity.sh`.
