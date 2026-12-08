---
status: approved
issue: 570
intent: intent/2026-12-08-570-artifact-trail-binding.md
---

# Spec: Stop artifacts moving between trails

## Design

### Decisions carried from the approved intent

- **D1:** reporting a digest that is bound to trail A into trail B returns
  **409**, and nothing is written. The plain-text body names A:
  `artifact is bound to trail <A>`. The CLI already prints the body of a
  failed report (`cmd/cli/recording.go:237`: `server returned error code:
  409, body: …`), so it prints the bound trail without any CLI change.
- **D2:** reporting the digest into the trail it is already bound to
  succeeds (201), as today. Retries and outbox replays (#526) are unchanged.
- **D3:** a report without `trail_id` never clears a binding.
- **D4:** a digest whose `trail_id` is NULL can be bound once. Every later
  change is refused under D1.
- **D5:** a digest owned by another tenant still gets today's 409,
  `artifact could not be registered`, which says nothing about that tenant.

### The handler

The only writer of `artifacts.trail_id` is `handleReportArtifact`
(`pkg/api/artifact_handlers.go:25`). `grep -rn "UPDATE artifacts"` finds no
other writer. The insert stays as it is:
`INSERT … ON CONFLICT (sha256) DO NOTHING` (`artifact_handlers.go:67`). On a
conflict, the unconditional `UPDATE` at `:80` is replaced by:

```sql
-- only when the request names a trail
UPDATE artifacts SET trail_id = $1
 WHERE sha256 = $2 AND org_id = $3 AND trail_id IS NULL
```

If that statement updates no row, the handler reads the binding:

```sql
SELECT trail_id FROM artifacts WHERE sha256 = $1 AND org_id = $2
```

| Read result | Response |
|---|---|
| no row (another tenant's digest) | 409 `artifact could not be registered` (D5) |
| the request has no `trail_id` | 201; the stored binding is kept (D3) |
| stored trail = requested trail | 201 (D2) |
| stored trail ≠ requested trail | 409 `artifact is bound to trail <stored>` (D1) |

- **The race.**
  - The `UPDATE` is the only write, and its `trail_id IS NULL` condition is
    re-checked under the row lock (READ COMMITTED, which is what
    `beginRecording` uses at `recording_idempotency.go:67`, and Postgres's
    default for unkeyed requests). Two concurrent reports that both try to
    bind a NULL digest cannot both succeed: the loser's `UPDATE` matches no
    row, and its read then sees the winner's trail.
  - Two concurrent first reports: one insert wins. The other's
    `DO NOTHING` waits for that commit, and then takes the same path.
- **The response trail.** The 201 body carries the stored `trail_id`, not
  the request's. A report without `trail_id` then shows the real binding.
  The other fields of the response are unchanged.
- **Deleted trails.** `trails` deletion sets `artifacts.trail_id` to NULL
  (`schema.sql:97`, `ON DELETE SET NULL`). Such a digest can be bound once
  more under D4. That is acceptable: its old trail no longer exists to
  vouch for it.
- **Unchanged:** the org check of `trail_id` (`requireTrailInOrg`), the
  `artifact` CMDB event, which still fires on every successful report, and
  the 201 status.

### Docs

- **OpenAPI:** `POST /api/v1/artifacts` (`pkg/api/swagger.go:490`) gains a
  409 response describing both bodies.
- **`docs/UPGRADING.md`:** a new top section, "Artifacts stay on their
  trail". It covers:
  - the 409 and its body;
  - what a pipeline does about it: a content-identical rebuild (the case
    `docs/ci-provenance.md:205` calls stable) is already registered. Skip
    the report, or attest against the trail named in the 409;
  - that bindings moved before this release are not detected.

## Alternatives rejected

- **`INSERT … ON CONFLICT DO UPDATE … WHERE`, as one statement.** When RLS is
  on, Postgres raises an error, rather than skipping the row, when the
  conflicting row fails the `UPDATE` policy. A digest owned by another
  tenant would then return a 500 instead of D5's 409.
- **A database trigger that forbids changing a non-NULL `trail_id`.**
  Stronger in principle, but there is one writer, and a trigger also blocks
  an operator's deliberate SQL repair. Not worth a migration here.
- **200 with a warning.** Rejected by the owner at intent (option b): the
  second pipeline's evidence would silently land on another trail.
- **Many trails per digest (a join table).** Out of scope by the owner's
  decision (option c). Every reader in the intent's table would change.
- **A distinct CLI exit code for "already bound".** Nobody asked for it;
  the body is printed already. Add it if pipelines need to branch on it.

## Risks

- **Reproducible pipelines start failing.** A pipeline that rebuilds
  identical bytes on a new commit, and so creates a new trail, now fails at
  `fides artifact report` with a 409. That is the owner's accepted trade-off
  (option a). `UPGRADING.md` says how to handle it.
- **Fides' own publish workflow** (`.github/workflows/publish-ghcr.yml:404-472`)
  creates a new trail for each run attempt and then reports the image and
  its child digests.
  - `APK_REFRESH=<run_id>-<run_attempt>` (`:135`) forces the runtime stage
    to rebuild on every run. Whether that always changes the digest has not
    been verified: an `apk upgrade` that installs nothing new may produce
    an identical layer.
  - If the digest stays the same, a re-run fails at the report step on
    sarc-aws's Fides.
  - The plan must check this. If it is a real case, the workflow gets the
    fix that `UPGRADING.md` recommends; the server does not change.
- **An existing integration test asserts the old behaviour.**
  `TestArtifactMutationTenantOwnershipIntegration`
  (`pkg/api/auth_routes_integration_test.go:385-392`) moves a digest to a
  new trail and expects 201. It changes to expect 409 and an unchanged
  binding.
- **History.** Bindings that were moved before this release cannot be found.
  Out of scope, as the intent states.
- **Hosts.** No migration, no config. The change reaches sarc-aws on the
  next CI deploy, after merge.

## Verification

- **Red first:** a new `TestIntegrationArtifactTrailBinding` in
  `pkg/api/artifact_trail_binding_integration_test.go`, through the real
  router with a Writer session. Run against the unchanged handler, it must
  fail on cases 3, 4, 6 and 8.
  1. A first report into A: 201, bound to A.
  2. The same report into A again, with and without an `Idempotency-Key`:
     201, still A.
  3. A report into B: 409, a body containing A's id, still A.
  4. A report with no `trail_id`: 201, the response `trail_id` is A, still A.
  5. A digest stored with a NULL trail, reported into B: 201, bound to B.
     Then into C: 409, still B.
  6. Concurrent: a NULL-trail digest reported into B and C at the same
     time. Exactly one 201 and one 409. The stored trail is the 201's trail.
  7. Another tenant's digest: 409 `artifact could not be registered`; the
     row is unchanged.
  8. Trail A has a failing attestation and trail B a passing one. After the
     refused move in case 3, `admission.NewDBChecker(...).CheckImage`
     returns `Compliant: false`. Before the fix it returns `true`. This is
     the attack the intent describes.
- The updated `TestArtifactMutationTenantOwnershipIntegration` passes.
- **Repo gates:**
  - `go build ./...`, `go vet ./...`, `go test -p 1 ./...`;
  - the CI integration command against `postgres:15-alpine`;
  - gosec (`-severity medium -confidence high`);
  - the OpenAPI tests (`-run 'OpenAPI|Documented|Swagger'`);
  - `scripts/check-docs-web-parity.sh`.
