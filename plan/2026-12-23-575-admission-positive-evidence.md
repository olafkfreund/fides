---
status: draft
issue: 575
spec: spec/2026-12-23-575-admission-positive-evidence.md
tiers:
  1: "standard — new unit and integration tests; the red run is their check"
  2: "standard — one new counter in the hand-rolled exporter, with a unit test"
  3: "heavy — security: changes what the admission gate admits, regardless of size"
  4: "light — documentation and one comment-only manifest edit, checked by the parity script and greps"
  5: "light — gates only, no edits"
reviewers:
  - codex        # plan review (agent-team on)
  - codex-diff   # diff review (agent-team on)
files:
  - plan/2026-12-23-575-admission-positive-evidence.md
  - pkg/admission/admission.go
  - pkg/admission/checker.go
  - pkg/admission/admission_test.go
  - pkg/api/server.go
  - pkg/api/admission_test.go
  - pkg/api/admission_evidence_integration_test.go   # new
  - pkg/telemetry/telemetry.go
  - pkg/telemetry/telemetry_test.go
  - docs/UPGRADING.md
  - docs/features.md
  - web/features.md
  - kubernetes/admission-webhook.example.yaml
dependencies: []
---

# Plan: Admission requires positive evidence and digest pinning

## Summary of the approved decisions

Today the admission webhook admits a registered image with no evidence
(`pkg/admission/checker.go:52`, `total == 0 || compliant == total`, and
`:53-56` for an artifact with no trail) and admits any unpinned image with a
warning, even in enforce mode (`pkg/admission/admission.go:139-143`).

Decisions (spec D1-D6):

- **D1:** two new checks. `no_evidence`: a registered image whose trail has
  zero attestations, or that has no trail. `unpinned`: an image reference
  without a valid `@sha256:` digest. `ImageStatus` gains `Attested bool`
  (`total > 0`); `Compliant` keeps its meaning. No SQL change.
- **D2:** one new env var, `FIDES_ADMISSION_STRICT=audit|enforce|off`,
  default `audit`, read per review like `FIDES_ADMISSION_MODE`:

  | `MODE` | `STRICT` | old checks | new checks |
  | ------ | -------- | ---------- | ---------- |
  | enforce | enforce | deny | deny |
  | enforce | audit (default; also unset, empty, unknown) | deny | would-deny |
  | audit | audit or enforce | would-deny | would-deny |
  | any | off | as today | skipped (today's behaviour) |

  Audit mode never denies. `off` is today's behaviour exactly: an unpinned
  image keeps today's warning, a zero-evidence image passes silently, and
  neither is a would-deny.
- **D3:** a would-deny is a failed check that does not deny (the four check
  names `shadow`, `noncompliant`, `unpinned`, `no_evidence`). A check error
  is not one. Each would-deny keeps its admission warning and adds one log
  line `admission: would-deny check=<check> namespace=%q image=%q` and one
  increment of `fides_admission_would_deny_total{check="<check>"}`. No
  namespace label on the counter (unbounded on a possibly unauthenticated
  endpoint); per-namespace counts come from the log.
- **D4:** independent of PR #598 (#570); based on `origin/main`.
- **D5:** docs: a top section in `docs/UPGRADING.md`, a new
  `## 28. Kubernetes admission webhook` in `docs/features.md` and
  `web/features.md`, and the new variable in the reference manifest.
- **D6:** `WarnAdmissionConfig` logs an unknown `FIDES_ADMISSION_STRICT`,
  and enforce mode with strict not enforced.

Fixed strings (tests match them):

- no-evidence reason: `image %q is registered but has no attestations in Fides (no positive evidence)`
- unpinned reason: today's `image %q is not digest-pinned; Fides cannot verify it`
- suffix on a new-check warning that is a would-deny, after one space:
  `(would deny with FIDES_ADMISSION_STRICT=enforce)`
- startup, unknown value:
  `admission: FIDES_ADMISSION_STRICT=%q is not audit, enforce or off; using audit`
- startup, enforce not strict:
  `admission: FIDES_ADMISSION_MODE=enforce but FIDES_ADMISSION_STRICT is not enforce; unpinned images and images without attestations are admitted and logged as would-deny`

Not done (smallest safe option): no per-namespace strictness, no outbox
events, no counting of trail-less artifact-level attestations, no
logging of real denials, no swagger change (the wire format is unchanged).

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 enforce + strict enforce denies a registered image with no attestations or no trail, and admits one with passing attestations | step 1 integration test, red before step 3, green after | pre-merge |
| O2 enforce + strict enforce denies an unpinned image | step 1 unit test `TestAdmissionStrictUnpinnedImage`, red before step 3, green after | pre-merge |
| O3 strict unset or off admits everything admitted before; audit mode never denies | step 1 and step 3 tests (strict unset, off, audit + enforce) and the unchanged existing admission tests | pre-merge |
| O4 each would-deny logs check, namespace and image, and increments the per-check counter; docs give the per-namespace query | step 1 tests assert the log line and the `/metrics` delta; step 2 unit test; step 4 greps | pre-merge |
| O5 UPGRADING top section, features section in docs/ and web/, manifest names the variable | step 4 parity script and greps | pre-merge |
| O6 an operator reads would-deny counts per namespace from the deployed server | post-merge item 1, the documented `kubectl logs` query, with the owner's OK | post-merge |

## Steps

1. **Red tests.**
   - `pkg/api/admission_test.go`, after `TestAdmissionAuditAllowsUnpinnedImage`
     (`:66-79`): add `TestAdmissionStrictUnpinnedImage`. Table over
     `FIDES_ADMISSION_MODE` / `FIDES_ADMISSION_STRICT`, one image
     `nginx:latest`, request `namespace` `team-a`, `postReview` (`:18-32`)
     with `newTestServer()` (nil DB is fine, an unpinned image never hits
     the checker), log captured with `log.SetOutput(&buf)` and restored in
     `t.Cleanup` as in `TestWarnAdmissionConfig` (`:187-191`):
     1. enforce / enforce: denied, `Status.Message` contains
        `is not digest-pinned`, 0 would-deny lines.
     2. enforce / unset: allowed, a warning contains
        `would deny with FIDES_ADMISSION_STRICT=enforce`, exactly one line
        containing `admission: would-deny check=unpinned namespace="team-a"`.
     3. enforce / `bogus`: as case 2.
     4. audit / enforce: as case 2.
     5. enforce / off: allowed, a warning contains `is not digest-pinned`,
        no warning contains `would deny`, 0 would-deny lines.
   - `pkg/api/admission_evidence_integration_test.go` (new):
     `TestIntegrationAdmissionPositiveEvidence`.
     - `f := newRouteAuthFixture(t)`
       (`pkg/api/auth_routes_integration_test.go:64`); use `f.pool`,
       `f.own["org"]`, `f.own["flow"]`, `f.handler`.
     - Seed with `mustExec`: three trails on `f.own["flow"]`
       (`INSERT INTO trails (id, flow_id, name) VALUES ($1, $2, $3)`):
       `empty` (no attestations), `pass` (one attestation,
       `is_compliant = true`), `fail` (one true, one false). Attestation
       insert as in `seedMutationTenant` (`:169`) plus `is_compliant`.
       Four artifacts in `f.own["org"]` with `randSHA256()`
       (`pkg/api/attest_fetch_integration_test.go:28`): on `empty`, with
       `trail_id` NULL, on `pass`, on `fail`
       (`INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES ($1, $2, $3, 'fixture', 'docker')`).
     - Send reviews as `checkAdmission` does (`:684-722`):
       `t.Setenv("FIDES_ADMISSION_TOKEN", "")`,
       `FIDES_ADMISSION_ORG_ID=f.own["org"]`,
       `serveMutation(t, f.handler, "POST /api/v1/admission/validate", body, nil, 200, "")`,
       body with `"namespace":"team-a"` and image
       `images.example.invalid/x@sha256:<sha>`. Snapshot with `f.snapshot`
       before and assert `changedRouteTables` is empty after each review.
     - Subtests, enforce / enforce: `empty` and `no-trail` denied with
       `has no attestations in Fides`; `pass` allowed; `fail` denied with
       `fails Fides compliance`.
     - Subtests, enforce / unset: `empty` and `no-trail` allowed with the
       would-deny warning suffix and one log line each containing
       `check=no_evidence namespace="team-a"`; `pass` allowed with no
       warnings.
     - Counter: `GET /metrics` through `f.handler` before and after the
       enforce / unset subtests; the value of
       `fides_admission_would_deny_total{check="no_evidence"}` (0 when the
       line is absent) rises by exactly 2.
   → verify by `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m`
   with `FIDES_TEST_DB_DSN` set (keyword form, Postgres on port 55475).
   Expected red on the unchanged code: unpinned cases 1-4 fail (case 1
   allowed; cases 2-4 have no suffix and no log line); integration
   enforce / enforce `empty` and `no-trail` fail (allowed), the
   enforce / unset cases fail (no suffix, no log line), the counter check
   fails. Unpinned case 5, `pass` and `fail` pass.
   Deps: none
   Traps:
   - The test name must contain `Integration` so CI's
     `-run 'Integration|EndToEnd'` (`.github/workflows/go-build.yml:219`)
     selects it; `pkg/admission` is not in that CI command, so DB tests
     live in `pkg/api`.
   - `newRouteAuthFixture` sets `FIDES_RLS_ENABLED=false`; `DBChecker`
     scopes by org in-query, so that is fine.
   - `telemetry.Instance` is global; assert a delta, never an absolute.
   - Keyword DSN only (`host=localhost port=55475 user=postgres password=pg dbname=fides sslmode=disable`).
   Skills: none

2. **Counter.** `pkg/telemetry/telemetry.go`:
   - `:16-24`: add `admissionWouldDeny map[string]int64` to
     `MetricsCollector`.
   - New method `func (c *MetricsCollector) AdmissionWouldDeny(check string)`:
     takes `c.mu.Lock()`, makes the map if nil, increments.
   - `PrometheusExporter` (`:81-122`), after the route loop (`:94`): write
     `# HELP fides_admission_would_deny_total Admission checks that failed but did not deny (audit mode or FIDES_ADMISSION_STRICT).`,
     `# TYPE fides_admission_would_deny_total counter`, then one line per
     check in sorted order:
     `fides_admission_would_deny_total{check="<check>"} <n>`.
   - `pkg/telemetry/telemetry_test.go`: `TestAdmissionWouldDenyCounter` on a
     fresh `&MetricsCollector{}`: two `no_evidence`, one `unpinned`, scrape
     with `httptest`, expect both lines with 2 and 1.
   → verify by `go test ./pkg/telemetry/ -count=1` → ok.
   Deps: none
   Traps: the exporter holds `c.mu.RLock()`; the new method must take the
   write lock. Check names are fixed strings from `pkg/admission`, never
   request data, so no label escaping is needed; do not add a namespace
   label.
   Skills: none

3. **Gate change.**
   - `pkg/admission/admission.go`:
     - `:17-25`: add `type Strict string`, `StrictAudit = "audit"`,
       `StrictEnforce = "enforce"`, `StrictOff = "off"`, and
       `func ParseStrict(s string) (Strict, bool)`: `enforce` and `off`
       map to themselves, `""` and `audit` to `StrictAudit` with `true`,
       anything else to `StrictAudit` with `false`.
     - `:107-111`: `ImageStatus` gains `Attested bool` (the trail has at
       least one attestation).
     - `:118-122`: `Reviewer` gains `Strict Strict`; its zero value acts
       as `StrictAudit` (only `StrictEnforce` enforces, only `StrictOff`
       skips).
     - `:124-129`: `Decision` gains `WouldDeny []WouldDeny`, with
       `type WouldDeny struct{ Check, Image string }`.
     - `:131-167` `Evaluate`: one local helper decides each failed check.
       Old checks (`shadow` `:153-154`, `noncompliant` `:155-156`) deny in
       enforce mode, else warn with today's text and record a would-deny.
       New checks (`unpinned` at `:140-143`, `no_evidence` as a new
       `case st.Registered && st.Compliant && !st.Attested`) are skipped
       under `StrictOff` (an unpinned image then gets today's warning
       only); deny when mode is enforce and strict is enforce; otherwise
       warn with the reason plus the suffix and record a would-deny. The
       check-error path (`:144-151`) is unchanged. Update the doc
       comments (`:1-5`, `:131-134`).
     - `:170-188` `Review`: after `Evaluate`, for each would-deny,
       `log.Printf("admission: would-deny check=%s namespace=%q image=%q", …, req.Namespace, …)`
       and `telemetry.Instance.AdmissionWouldDeny(check)`.
   - `pkg/admission/checker.go:44-56`: set `status.Attested = total > 0`
     in the trail branch; in the no-trail branch leave `Compliant = true`,
     `Attested` false, and fix the comment.
   - `pkg/api/server.go`:
     - `:831-834`: `strict, _ := admission.ParseStrict(os.Getenv("FIDES_ADMISSION_STRICT"))`;
       `:851`: pass `Strict: strict`. Update the comment at `:807-809`.
     - `WarnAdmissionConfig` (`:779-791`): D6's two log lines.
   - `pkg/admission/admission_test.go`: `fakeChecker` entries gain
     `Attested: true` where the test means "good"
     (`:54`, `:100`). Add `TestParseStrict` and `TestEvaluateStrictMatrix`
     (table over mode × strict × {unpinned, zero-evidence, good}, checking
     `Allowed`, the message or warning text, and `WouldDeny`). Keep
     `TestEvaluateUnpinnedImageWarnsNotDenied` (`:87-96`): default strict
     still allows.
   - `pkg/api/admission_test.go`: add `TestWarnAdmissionConfigStrict`
     (enforce + unset → the enforce-not-strict line; enforce + enforce →
     none; audit + `bogus` → the unknown-value line only).
   → verify by `go test ./pkg/admission/ ./pkg/api/ -count=1` → ok, then
   the step 1 command → PASS all cases.
   Deps: 1, 2
   Traps:
   - Audit mode must never deny, even with `STRICT=enforce`.
   - Keep the existing warning and denial texts: `checkAdmission` asserts
     `is not registered in Fides` and that audit responses carry warnings.
   - `%q` for namespace and image in the log line: both are caller
     controlled while `FIDES_ADMISSION_TOKEN` is unset.
   - `pkg/admission` importing `pkg/telemetry` is safe: telemetry imports
     only the standard library.
   - Do not move the unpinned branch below the checker call: an unpinned
     image must never reach the database.
   - `TestWarnAdmissionConfig` (`pkg/api/admission_test.go:187`) counts its
     own three messages only; the new lines must not reuse its substrings
     (`denying every review`, `unauthenticated`, `shorter than 32`).
   Skills: none

4. **Docs.**
   - `docs/UPGRADING.md`: new section above `## Admission webhook`
     (`:10`): `## Admission: positive evidence and digest pinning`. Says:
     the two checks; the D2 table in prose; nothing is denied on upgrade;
     watch the would-deny log and counter, pin images and record evidence,
     then set `FIDES_ADMISSION_STRICT=enforce`; rollback is `audit` or
     `off` and a rollout; audit mode never denies.
   - `docs/features.md` before `## Fides' own supply chain` (`:687`) and
     `web/features.md` before it (`:572`): `## 28. Kubernetes admission webhook`,
     same headings in both. Content: what it checks (shadow,
     non-compliant, unpinned, no evidence); `FIDES_ADMISSION_MODE`,
     `FIDES_ADMISSION_STRICT` and the D2 table; `FIDES_ADMISSION_ORG_ID`
     and `FIDES_ADMISSION_TOKEN` in one line each with a pointer to
     `docs/UPGRADING.md` and `kubernetes/admission-webhook.example.yaml`;
     a `### Counting would-be denials` subsection with the counter and
     these queries:

     ```bash
     kubectl -n fides logs -l app=fides-server --since=24h --tail=-1 --max-log-requests=20 \
       | grep -o 'admission: would-deny check=[a-z_]* namespace="[^"]*"' \
       | sort | uniq -c | sort -rn
     ```

     ```text
     fields @message
     | filter @message like /admission: would-deny/
     | parse @message 'check=* namespace="*"' as check, namespace
     | stats count(*) by namespace, check
     ```

     and the rollout order (spec "Rollout order"). Note under the
     `kubectl` query that the selector is `app=fides-server` for
     `kubernetes/fides-deploy.yaml` (`:231-235`) and
     `app.kubernetes.io/name=<chart name>` for the Helm chart
     (`charts/fides/templates/_helpers.tpl:8`).
   - `kubernetes/admission-webhook.example.yaml`: header (`:1-3`) adds
     "unpinned or without attestations"; prerequisite 2 (`:12-14`) adds
     `FIDES_ADMISSION_STRICT` (default `audit` logs would-denies; set
     `enforce` after the counts reach zero).
   → verify by `bash scripts/check-docs-web-parity.sh` → exit 0;
   `grep -c 'FIDES_ADMISSION_STRICT' docs/UPGRADING.md docs/features.md web/features.md kubernetes/admission-webhook.example.yaml`
   → each ≥ 1; `grep -n -E '^## (Admission: positive evidence|Admission webhook)' docs/UPGRADING.md`
   → the new heading first, at `:10`; `grep -c '^## 28. Kubernetes admission webhook' docs/features.md web/features.md`
   → 1 each; `markdownlint-cli2 docs/UPGRADING.md docs/features.md web/features.md`
   → 0 issues; `yq -e . kubernetes/admission-webhook.example.yaml` → ok.
   Deps: none (text from the fixed strings above)
   Traps: `docs/UPGRADING.md` has no `web/` copy; the parity script checks
   headings of paired files only. `web/*.md` are the portal docs (kept,
   not overwritten by the portal build); edit both features files.
   Section numbers may clash with another wave branch at merge; the lead
   renumbers.
   Skills: none

5. **Gates** (manager).
   → `go build ./... && go vet ./...`; `go test -p 1 -count=1 ./...`; the CI
   integration command
   `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m`
   against `postgres:15-alpine -c fsync=off` on port 55475; and
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`
   → 0 issues. Remove the container after.
   Deps: 1, 2, 3, 4
   Traps: plain `gosec` under the local toolchain fails on export data; use
   the pinned line above.
   Skills: none

## Post-merge

1. After the CI deploy to sarc-aws, only with the owner's OK and only if the
   webhook is installed there: run the step 4 `kubectl logs` query
   (read-only) and confirm it returns counts per namespace (or none). Do
   not change `FIDES_ADMISSION_STRICT` there without the owner.

## Tests

- The step 1 command: red before step 3, green after.
- `go test ./pkg/admission/ ./pkg/telemetry/ ./pkg/api/ -count=1` → ok.
- The step 4 and step 5 commands as listed.

## Rollback

Operational: set `FIDES_ADMISSION_STRICT=audit` (or `off`) and roll the
server out; no data to undo. Code: revert the merge commit; no schema
change, nothing written by the change.

## Deviations

None yet.

## Evidence

## Review triage
