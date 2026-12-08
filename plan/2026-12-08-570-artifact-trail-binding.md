---
status: approved
issue: 570
spec: spec/2026-12-08-570-artifact-trail-binding.md
coders:
  3: claude   # independent: docs only, Deps none, its own drift/parity check passes alone while steps 1-2 run
tiers:
  1: "standard — new integration test plus one changed assertion; the red run is its check"
  2: "heavy — security (admission trusts the binding) and concurrency (the NULL→trail race), regardless of size"
  3: "light — one OpenAPI response and one UPGRADING section, checked by the existing OpenAPI tests and parity script"
  4: "light — gates only, no edits"
reviewers:
  - codex        # plan reviewer under the agent-team policy (step 2 is heavy)
  - codex-diff   # diff reviewer: a provider other than the implementers (Claude)
files:
  - plan/2026-12-08-570-artifact-trail-binding.md
  - pkg/api/artifact_handlers.go
  - pkg/api/artifact_trail_binding_integration_test.go
  - pkg/api/auth_routes_integration_test.go
  - pkg/api/swagger.go
  - docs/UPGRADING.md
dependencies: []
---

# Plan: Stop artifacts moving between trails

## Summary of the approved decisions

Today `POST /api/v1/artifacts` (`handleReportArtifact`,
`pkg/api/artifact_handlers.go:25-107`) re-binds an already registered digest
to whatever trail the caller names. On a primary-key conflict, an
unconditional `UPDATE artifacts SET trail_id = $1 WHERE sha256 = $2 AND
org_id = $3` (`:80`) runs, and a request without `trail_id` sets it to NULL.
Admission (`pkg/admission/checker.go:34-54`) and the compliance API
(`pkg/api/compliance_handlers.go:34`) judge a digest by that trail. So a
Writer can move a failing image onto a clean trail and get it admitted.

Decisions (spec D1–D5):

- **D1:** a digest bound to trail A, reported into trail B, gets 409 and
  nothing is written. Plain-text body, exactly
  `artifact is bound to trail <A uuid>`, via `http.Error`.
- **D2:** the same digest into the same trail gets 201 (retries, replays).
- **D3:** a report without `trail_id` never clears a binding.
- **D4:** a NULL binding (never set, or its trail was deleted; `ON DELETE
  SET NULL`, `schema.sql:97`) may be set once.
- **D5:** another tenant's digest still gets today's 409,
  `artifact could not be registered`, with nothing about that tenant.
- **The 201 body** carries the **stored** `trail_id`; the other fields are
  unchanged.
  - A keyed replay (#526) still returns the response exactly as it was
    first recorded (`recording_idempotency.go:92-101`), even if the binding
    was set later. "Stored" therefore means stored when the operation
    first succeeded.
  - This is the existing idempotency contract, not a new decision (codex
    r1 F2).
- **No** migration, **no** CLI change (the CLI already prints a failed
  report's body, `cmd/cli/recording.go:237`), **no** trigger, and **no**
  `ON CONFLICT DO UPDATE`: under RLS that raises an error on another
  tenant's row, which would be a 500, not D5.

**Resolved spec risk (Fides' own publish re-runs).** `publish-ghcr.yml:135`
passes `APK_REFRESH=<run_id>-<run_attempt>`. Both final stages declare it
(`Dockerfile.server:84`, `Dockerfile.reporter:26`).

BuildKit writes that value into the image config history of the `RUN`
step. Evidence from the published images of `origin/main` (`eeca66b`, a
run attempt 2):

```bash
docker buildx imagetools inspect ghcr.io/olafkfreund/fides-server:<sha> --format '{{json .Image}}'
```

shows `RUN |1 APK_REFRESH=47532869644-2 /bin/sh -c apk upgrade …`, and the
same for `fides-k8s-reporter`.

- A new attempt has a new `APK_REFRESH` value, so its config differs. So
  do its per-platform manifests, which are the child digests the workflow
  reports at `:464-472`, and the index that references them.
- A re-run therefore reports new digests into its new trail and does not
  hit D1. No workflow edit.
- Post-merge item 2 confirms it on the next real re-run.

## Steps

1. **Red test.** `pkg/api/artifact_trail_binding_integration_test.go`
   (new): add `TestIntegrationArtifactTrailBinding`, and change the
   expectation of the existing test; then run both against the unchanged
   handler to record red.
   → verify by `go test -p 1 ./pkg/api/ -run '^(TestIntegrationArtifactTrailBinding|TestArtifactMutationTenantOwnershipIntegration)$' -count=1 -v -timeout 30m`
   with `FIDES_TEST_DB_DSN` set. Expected red: cases 3, 4, 5, 6 and 8
   fail (in case 5, the B→C report gets 201 and stores C), and
   `TestArtifactMutationTenantOwnershipIntegration` fails on its new 409
   expectation.
   Deps: none
   Traps:
   - Reuse `newRouteAuthFixture(t)` (`auth_routes_integration_test.go:64`).
     It gives a private schema migrated by `db.Migrate`, two tenants
     (`f.own`, `f.other` maps with `org`, `flow`, `trail`, `sha`), Writer
     sessions in `f.sessions[auth.RoleWriter]`, `f.handler` (the real
     router), and `serveMutation(t, f.handler, "POST /api/v1/artifacts",
     body, cred, wantStatus, wantText)`. It also sets
     `FIDES_RLS_ENABLED=false`. Name the test `TestIntegration…`, so CI's
     `-run 'Integration|EndToEnd'` selects it.
   - New trails: `INSERT INTO trails (id, flow_id, name) VALUES ($1, $2, $3)`
     with `f.own["flow"]`, one per case. Use a fresh digest per case:
     64 hex characters, e.g. `fmt.Sprintf("%064x", n)` with a unique `n`.
   - Bodies: `{"sha256":…,"trail_id":…,"name":"x","type":"docker"}`.
     Without `trail_id`, omit the key.
   - Read the binding with `SELECT trail_id FROM artifacts WHERE sha256 = $1`
     into `sql.NullString`.
   - Cases, as `t.Run` subtests:
     1. A first report into A: 201, stored A.
     2. A into A again, once without a header and once with
        `Idempotency-Key: <uuid>` (build the request by hand; `serveMutation`
        sets no headers): 201 both times, stored A. Then send the keyed
        request again with the same key: 201 with a body byte-identical to
        its first response (replay contract).
     3. A digest on A, reported into B: send it with
        `f.denied(t, "POST /api/v1/artifacts", body, f.sessions[auth.RoleWriter], http.StatusConflict, "artifact is bound to trail "+A)`.
        That snapshots every table, row versions included, so it also
        proves that no event, recording row or same-value update was
        written. `events.Enqueue` writes `integration_events` whatever
        `FIDES_EVENTS_ENABLED` says (`pkg/events/events.go:65`). Stored A.
     4. A digest on A, reported without `trail_id`: 201, the JSON response's
        `trail_id` equals A, stored A.
     5. A digest inserted directly with `trail_id` NULL, reported into B:
        201, stored B. Then into C through `f.denied(...)`, 409, body
        `artifact is bound to trail <B>`, stored B.
     6. Concurrent: a digest inserted with NULL; two goroutines report it
        into B and C, released together by a closed channel. Exactly one
        201 and one 409; the stored trail is the 201's trail. Repeat 20
        times, a fresh digest each time, to make the race likely.
     7. A digest inserted for `f.other["org"]` on `f.other["trail"]`,
        reported by the own Writer into A: 409, body exactly
        `artifact could not be registered`, the stored row unchanged.
     8. The attack: trail A has one attestation with `is_compliant=false`,
        trail B one with `true`. Insert:
        `INSERT INTO attestations (trail_id,name,type_name,payload,is_compliant) VALUES ($1,'t','junit','{}',$2)`.
        Report the digest into A (201), then into B (409). Then
        `admission.NewDBChecker(f.pool).CheckImage(ctx, uuid.MustParse(f.own["org"]), digest)`
        must return `Registered: true, Compliant: false`. Before the fix it
        returns `Compliant: true`.
   - `TestArtifactMutationTenantOwnershipIntegration`
     (`auth_routes_integration_test.go:385-392`): the own-tenant report into
     `newTrail` now expects `http.StatusConflict`, text
     `"artifact is bound to trail " + f.own["trail"]`, and the stored trail
     still `f.own["trail"]`. Keep the other-tenant half unchanged.
   - The local integration Postgres needs `-c fsync=off -c
     synchronous_commit=off -c full_page_writes=off`, and go test needs
     `-timeout 30m`. Otherwise it hits the 10-minute default.

2. **Handler.** `pkg/api/artifact_handlers.go:76-94`: replace the
   `count == 0` branch.
   → verify by the step 1 command: all 8 cases and the changed test pass.
   Deps: 1
   Traps:
   - Exact new logic, in order, all through `q := s.q(r.Context())`, the
     recording transaction when keyed:
     1. If `trailID != nil`:
        `UPDATE artifacts SET trail_id = $1 WHERE sha256 = $2 AND org_id = $3 AND trail_id IS NULL`.
        If one row is affected, the binding is now `*trailID`. Go to 4.
     2. Otherwise, or on 0 rows:
        `SELECT trail_id FROM artifacts WHERE sha256 = $1 AND org_id = $2`
        into `uuid.NullUUID`.
     3. Decide:
        - `sql.ErrNoRows` → `http.Error(w, "artifact could not be registered", http.StatusConflict)`;
        - another error → `internalError`;
        - `trailID == nil` → the binding is the stored value;
        - stored valid and equal to `*trailID` → OK;
        - otherwise (stored valid and different) →
          `http.Error(w, "artifact is bound to trail "+stored.UUID.String(), http.StatusConflict)`
          and return.
        - Stored NULL with `trailID != nil`: only reachable if the bound
          trail was deleted (`ON DELETE SET NULL`) between the `UPDATE` and
          the `SELECT`. Return 409 `artifact could not be registered`. That
          is conservative, and a fresh report then binds it under D4. Put a
          one-line comment saying so.
     4. Set `artifact.TrailID` to the binding (nil if NULL) before
        `op.created`.
   - Do **not** change the insert, `requireTrailInOrg`, the
     `events.Enqueue` call or the 201. `op.rollback()` is deferred, so an
     early return writes nothing.
   - Keep the comment short: one line saying why the update is
     conditional (#570).
   - Heavy-step evidence: record the step 1 red run as `- 2 red:`.

3. **Docs.** `pkg/api/swagger.go` (the `post` under `"/artifacts"`, around
   `:490`): add a `"409"` response. Description: `Digest already bound to a
   different trail (body: "artifact is bound to trail <id>"), or registered
   by another tenant (body: "artifact could not be registered").` Follow the
   shape of the neighbouring responses in that entry. In the same entry's
   `"required"` list (`:518-523`), drop `"trail_id"`: D3 makes omission a
   supported, documented case, and the handler has always accepted it
   (`artifact_handlers.go:39`).
   `docs/UPGRADING.md`: add a new section at the top, above
   `## Admission webhook` (`:10`), titled `## Artifacts stay on their trail`,
   in four short points:
   - A digest bound to one trail and reported into another now gets 409
     with the bound trail's id, and nothing changes.
   - Same-trail re-reports and replays are unchanged, and a report without
     `--trail` no longer clears the binding.
   - A pipeline that rebuilds identical bytes on a new commit (see
     `docs/ci-provenance.md`, "stable across content-identical rebuilds")
     should skip the report, or attest against the trail named in the 409.
   - Bindings moved before this release are not detected.
   → verify by
   `go test ./pkg/api -run 'OpenAPI|Documented|Swagger' -count=1` → ok
   (JSON validity and route coverage only); `bash scripts/check-docs-web-parity.sh`
   → exit 0; and, because those do not check content:
   `grep -c 'artifact is bound to trail' pkg/api/swagger.go` → 1, and
   `grep -n '^## Artifacts stay on their trail' docs/UPGRADING.md` → one
   line, above `## Admission webhook`.
   Deps: none
   Traps: `docs/UPGRADING.md` has no `web/` copy, and the parity script
   checks only paired files. Do not edit `web/`, which is build output.

4. **Gates** (manager).
   → `go build ./... && go vet ./...`; `go test -p 1 -count=1 ./...`;
   the CI integration command
   `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m`
   against `postgres:15-alpine`; and
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`
   → 0 issues.
   Deps: 1, 2, 3
   Traps: plain `gosec` under the local Go 1.27 fails on export data; use
   the pinned toolchain line above.

## Post-merge

1. After the CI deploy to sarc-aws, only with the owner's OK: report an
   already-registered digest into a different test trail in a sandbox
   tenant, and confirm the 409 body. Read-only otherwise.
2. On the next publish-ghcr re-run, confirm that the report step passes,
   i.e. that the digest differs from the first attempt.

## Tests

- The step 1 command: red before step 2, green after.
- The step 3 and step 4 commands as listed.

## Rollback

Revert the merge commit. No data or schema change; bindings refused while
it was live are simply not moved.

## Deviations

- **Two files outside `files:`** (codex-diff r1 F2):
  - `examples/github-release/.github/workflows/fides-release.yml`
  - `examples/gitlab-release/.gitlab-ci.yml`

  Both report `docker image inspect .Id`, a config digest that a cached,
  content-identical rebuild keeps. So under D1 most commits that don't
  touch `app/` would fail at `fides artifact report`. The report step now
  prints the CLI output and continues only when it contains
  `artifact is bound to trail`; any other failure still exits 1. That is
  the owner's option (a): "the pipeline skips the report". The later
  `fides attest … --trail "$TRAIL_ID" --artifact-sha` steps are unchanged:
  ingest checks only that the digest is the caller's
  (`ingest_handlers.go:116`).

## Evidence

- 1: pkg/api/artifact_trail_binding_integration_test.go
- 1: pkg/api/auth_routes_integration_test.go
- 1: `go test -p 1 ./pkg/api/ -run '^(TestIntegrationArtifactTrailBinding|TestArtifactMutationTenantOwnershipIntegration)$' -count=1 -v -timeout 30m` (unchanged handler, postgres:15-alpine) → FAIL exactly as planned: subtests 3, 4, 5, 6, 8 FAIL (3: got 201 and `denied request wrote to [artifacts integration_events]`; 4: response trail_id nil, stored ""; 6: round 0 two 201s; 8: `admission status = {Registered:true Compliant:true}`), subtests 1, 2, 7 PASS, and TestArtifactMutationTenantOwnershipIntegration FAIL (got 201)
- 2 red: `go test -p 1 ./pkg/api/ -run '^(TestIntegrationArtifactTrailBinding|TestArtifactMutationTenantOwnershipIntegration)$' -count=1 -v -timeout 30m` (before step 2) → FAIL on subtests 3, 4, 5, 6, 8 and the ownership test, as in step 1
- 2: pkg/api/artifact_handlers.go
- 2: `go test -p 1 ./pkg/api/ -run '^(TestIntegrationArtifactTrailBinding|TestArtifactMutationTenantOwnershipIntegration)$' -count=3 -v -timeout 30m` → PASS all 8 subtests and the ownership test, 3 of 3 runs (60 race rounds in case 6)
- 3: pkg/api/swagger.go
- 3: docs/UPGRADING.md
- 3: `go test ./pkg/api -run 'OpenAPI|Documented|Swagger' -count=1` → ok; `bash scripts/check-docs-web-parity.sh` → "docs/ and web/ document the same sections."; `grep -c 'artifact is bound to trail' pkg/api/swagger.go` → 1; `grep -n -E '^## (Artifacts stay on their trail|Admission webhook)' docs/UPGRADING.md` → 10 and 17
- 4: `go build ./... && go vet ./...` → ok; `go test -p 1 -count=1 ./...` → all ok
- 4: `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m` (keyword DSN as in go-build.yml:218) → all 5 packages ok, 689 PASS, no FAIL or SKIP
- deviation: `actionlint examples/github-release/.github/workflows/fides-release.yml` → rc 0; `yq -e .` on both examples → ok; the report snippet run under `sh` with a stub `fides` → rc 0 for a "bound to trail" 409, rc 1 for a 500, rc 0 on success
- 4: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high -quiet ./...` → rc 0, no issues

## Review triage

- codex r1: 6 findings
- codex r1 F1 the publish-re-run risk was closed on an mtime inference, not evidence => fixed (plan: published image history shows the per-attempt `APK_REFRESH` value in the config, for both images)
- codex r1 F2 a keyed replay returns the trail_id recorded at first success, not the current binding => fixed (plan: replay contract stated; case 2 asserts a byte-identical replay)
- codex r1 F3 case 3 checked only trail_id, not that the 409 wrote nothing => fixed (plan: cases 3 and 5 use `f.denied`, which snapshots every table)
- codex r1 F4 the red list omitted case 5; the timeout was not in the command => fixed (plan: red cases 3, 4, 5, 6, 8; `-timeout 30m`)
- codex r1 F5 the zero-row path missed a concurrent trail deletion => fixed (plan: generic 409, retryable, with a comment)
- codex r1 F6 the docs checks pass with both edits absent; the OpenAPI entry requires trail_id despite D3 => fixed (plan: grep checks; `trail_id` dropped from `required`)
- codex-diff r1: 2 findings
- codex-diff r1 F1 [blocker] the red run, the green runs and the step 4 gates could not be observed by the reviewer (FIDES_TEST_DB_DSN unset there) => rejected: a gap in the review environment, not in the change. The manager ran each command against postgres:15-alpine and recorded the output in Evidence, and CI's rls-integration job re-runs the integration suite on the PR.
- codex-diff r1 F2 the shipped GitHub and GitLab release examples fail at `fides artifact report` on a content-identical rebuild => fixed (Deviations: both examples skip a "bound to trail" 409)
