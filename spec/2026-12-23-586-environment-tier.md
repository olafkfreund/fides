---
status: approved
issue: 586
intent: intent/2026-12-23-586-environment-tier.md
---

# Spec: Mark which environments are production

## Design

### Decisions (owner-approved, from the Exposure roadmap Stage 3)

- **D1:** an explicit, nullable `environments.tier` column. Allowed values
  `production`, `staging`, `dev`; NULL means unset (unknown). A CHECK
  constraint enforces the set. The tier is never inferred from `type` (the
  runtime) or from tags.
- **D2:** the tier is settable through the existing environment create and
  update API, the CLI and the portal Environments page. List and get output
  show it, and so does MCP `list_environments`.
- **D3:** the tier is set with the same role as the other environment
  fields, and tenant isolation is the existing `org_id` scoping and RLS.
- **D4:** no consumer yet (SLAs and exposure come later). The docs mention
  the field, and the OpenAPI document describes it.

### Decisions taken here (smallest safe option)

- **D5, the role.** D3 says "like other environment fields". Those are
  Admin-only today: `POST /api/v1/environments` and
  `PATCH /api/v1/environments/{id}` both use
  `withMutationRole(auth.RoleAdmin, …)` (`pkg/api/server.go:205`, `:207`).
  The tier keeps that rule. No route changes, and Writer keys cannot set it.
  The roadmap brief said "Writer"; lowering the role of the whole create and
  PATCH routes would be a security change beyond this issue.
- **D6, the API shape.** The JSON field is `tier`, a string. `""` in a
  response means unset (the column is NULL). A string, not a pointer, keeps
  `environmentRecord` comparable, which
  `environment_lifecycle_integration_test.go:43,54` relies on.
- **D7, the write rules.**
  - Create: `tier` is optional. Omitted or `""` leaves the stored tier
    alone on the name upsert, and stores NULL on a new row. A value sets it.
  - PATCH: omitted keeps it; `""` clears it to NULL; a value sets it.
  - Anything other than `""`, `production`, `staging` or `dev` is a 400
    `invalid tier: must be production, staging or dev`. Matching is exact:
    `Production` and `prod` are rejected.
  - JSON `null` means the same as omitting the key, on both routes. That is
    how PATCH already treats `null` for `name`, `type` and `description`
    (all `*string`, `:112-116`), so `tier` follows the same rule. A
    non-string value (`true`, `5`) fails the decoder and gets the existing
    400 from `badRequest` (`:45-47`, `:117-119`); nothing is written.
    (codex r1 F2)
- **D8, the CLI.** `fides env create` gets `--tier`, and a new
  `fides env set-tier --env <id> --tier <tier>` calls the PATCH. There is no
  general `env update` command, and this issue does not add one. `--env`
  matches the sibling `env archive` flag. Clearing is portal/API only.
- **D9, the portal.** The Environments page has no create form today
  (`page.tsx` only lists, archives and manages MCP connections), so the
  issue's "create form select" has nothing to attach to. The page shows the
  tier as a `Chip` next to the name and puts a tier `<select>` (unset,
  production, staging, dev) on each row, which PATCHes. The server enforces
  Admin; a 403 shows in the page's existing error banner, as the Archive
  button does.
- **D10, no switch.** The change is additive, so no feature flag and no
  `docs/UPGRADING.md` section.

### Migration `0035_environment_tier.sql`

```sql
ALTER TABLE environments ADD COLUMN IF NOT EXISTS tier TEXT;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'environments_tier_check'
                   AND conrelid = 'environments'::regclass) THEN
    ALTER TABLE environments ADD CONSTRAINT environments_tier_check
      CHECK (tier IN ('production', 'staging', 'dev'));
  END IF;
END $$;
```

- The guard matches on the table as well as the name. Integration
  fixtures give each test its own schema in one database, with `public`
  on the search path (`pkg/api/auth_routes_integration_test.go:75-99`), so
  a name-only lookup could find `public.environments`' constraint and skip
  adding one to the fixture's table. `'environments'::regclass` resolves
  through the same search path as the `ALTER`. (codex r1 F1)
- A NULL passes the CHECK, so existing rows need no backfill and the
  FORCE RLS backfill pattern does not apply.
- Adding a nullable column without a default changes only the catalogue.
  The CHECK scans the table once under the ALTER lock; `environments` is
  small (tens of rows per tenant).
- `environments` is already in the RLS table list (`schema-rls.sql:51`), and
  RLS is per row, so a new column needs no policy or grant.
- The number is the next free one today (`0034` is the highest). The lead
  renumbers at merge if another branch takes it.

### Handlers (`pkg/api/environment_handlers.go`)

- `createEnvironmentReq` (`:29-33`) gains `Tier string` (tag `json:"tier"`).
  `environmentRecord` (`:77-81`) embeds it, so get and PATCH responses carry
  `tier` with no further struct change.
- A helper `validEnvironmentTier(s string) bool` accepts `""` and the three
  values.
- Create (`:53-61`): insert `NULLIF($7, '')`; the upsert's `SET` adds
  `tier = COALESCE(EXCLUDED.tier, environments.tier)`; `RETURNING id,
  COALESCE(tier, '')`, so the 201 body (`:72-74`) shows the stored tier.
- Get (`:95-97`), PATCH (`:127-132`) and `writeEnvironmentRecord` (`:139`)
  select and scan `COALESCE(tier, '')`. PATCH's request struct
  (`:112-116`) gains `Tier *string`, and its SET adds
  `tier = CASE WHEN $6::text IS NULL THEN tier ELSE NULLIF($6, '') END`.
- List (`:183-186`, scan `:202`) and the audit export (`:328-330`) both fill
  `environmentView` (`:161-170`), which gains `Tier string` (tag `json:"tier"`).
- A `23514` (check violation) from the database cannot happen after the
  handler's validation, so no new error mapping is added.

### MCP, OpenAPI, docs

- MCP: `list_environments` returns the list body verbatim
  (`cmd/mcp/main.go:511-519`), so `tier` appears with no code change.
- OpenAPI: `EnvironmentFields` (`pkg/api/swagger.go:3899-3909`) gains
  `tier` (string, enum `"", production, staging, dev`, with a description).
  POST, PATCH and the `Environment` response all reference that schema
  (`:672`, `:714`, `:4052`).
- Docs: `docs/cli-reference.md:125` and `web/cli-reference.md:125` get the
  `--tier` flag and a `fides env set-tier` row.

## Alternatives rejected

- **The issue body's `NOT NULL DEFAULT ''` column with `development`.**
  The approved D1 chose a nullable column and `dev`. NULL says "unknown"
  in SQL, which is what consumers will test for.
- **Infer from `type`, name or tags.** Ruled out by D1: a k8s cluster can be
  any stage, and names are free text.
- **A tag (`tags.tier`).** Free-form JSON has no CHECK and no schema, and
  `PUT …/tags` replaces all tags.
- **Open the create and PATCH routes to Writer.** That would also let Writer
  keys rename or retype environments (see D5).
- **A general `fides env update`.** More flags than the issue needs; can
  come later.
- **A portal create form.** None exists today; building one is outside this
  issue (D9).

## Risks

- **Clients that compare whole environment objects** see a new `tier` key.
  The CLI prints the body, the MCP passes it through, and the Terraform
  provider decodes into its own struct and ignores unknown keys. Low risk.
- **A re-registration clears a tier by mistake.** Prevented by D7: an
  omitted or empty `tier` on create keeps the stored value, which the test
  covers.
- **Migration on sarc-aws.** It runs at boot through `db.Migrate`
  (`pkg/db/migrate.go:19`) under `WithSchemaLock` (`cmd/server` start-up,
  `pkg/db/schemalock.go:39`). The ALTER is brief; the table is small.
- **Number clash with a parallel branch.** The lead renumbers at merge;
  `IF NOT EXISTS` keeps a rerun harmless.

- **Rolling back.** `Migrate` skips any file already recorded in
  `schema_migrations` (`pkg/db/migrate.go:40-48`). Dropping the column by
  hand would leave 0035 recorded, and a later redeploy would not add it
  back. So a rollback reverts the code only and leaves the nullable column.
  (codex r1 F5)

## Verification

- O1: `TestEnvironmentTierMigrationIntegration` (`pkg/db`) applies the 0035
  SQL twice to a temp-schema `environments` table and expects SQLSTATE
  `23514` for `'prod'`. A temp schema shadows any `public.environments`
  that already has the constraint, which is the F1 case. The API test
  also expects `23514` from its own fixture schema.
- O2: `TestIntegrationEnvironmentTier` creates with a tier, PATCHes it to
  each value including `dev`, clears it with `""`, and checks that `null`
  keeps it and `true` is a 400 that changes nothing; a Writer PATCH gets
  403. `TestEnvTierCommands` (`cmd/cli`, httptest server) checks the
  method, path and body that `env create --tier` and `env set-tier` send.
  The portal builds. A manual check against a local server changes and
  clears a tier, reloading after each.
- O3: the API test reads the tier back from GET, PATCH and the list
  endpoint, asserting that `tier` is present as a JSON string. MCP and
  `fides env list` print the list body unchanged.
- O4: the migration test seeds a production-looking row before 0035 runs
  and expects `tier IS NULL` afterwards. The API test re-registers by name
  without `tier`, and with `""`, and expects the stored tier to stay.
- O5: a unit test parses `SwaggerJSON` and asserts
  `EnvironmentFields.properties.tier.enum` is `["", "production",
  "staging", "dev"]` with a description. A `grep` checks the `--tier` and
  `env set-tier` rows in both CLI references, and the parity script passes.
