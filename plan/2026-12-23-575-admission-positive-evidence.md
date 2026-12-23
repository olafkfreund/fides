---
status: approved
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
  whose text after the first `@sha256:` is not exactly 64 lowercase hex
  characters. Today's `extractDigest` (`pkg/admission/admission.go:87-105`)
  accepts a valid 64-character prefix followed by anything (`:95-98`), so
  the strict check uses a new exact test instead (codex r1 F1). The DB
  lookup keeps `extractDigest`, so the old checks give the same verdict for
  such a reference as today; only the new `unpinned` check flags it.
  `ImageStatus` gains `Attested bool` (`total > 0`); `Compliant` keeps its
  meaning. No SQL change.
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
  is not one, and neither is a check that denies. A would-deny recorded
  earlier in the same review is kept when a later image denies the Pod,
  including the early return on a check error in enforce mode
  (`pkg/admission/admission.go:146-148`), which must return the
  would-denies collected so far (codex r1 F4). Each would-deny keeps its admission warning and adds one log
  line `admission: would-deny check=<check> namespace=%q image=%q` and one
  increment of `fides_admission_would_deny_total{check="<check>"}`. No
  namespace label on the counter (unbounded on a possibly unauthenticated
  endpoint); per-namespace counts come from the log.
- **D4:** independent of PR #598 (#570); based on `origin/main`.
- **D5:** docs: a top section in `docs/UPGRADING.md`, a new
  `## 28. Kubernetes admission webhook` in `docs/features.md` and
  `web/features.md`, and the new variable in the reference manifest.
- **D6:** `WarnAdmissionConfig` logs an unknown `FIDES_ADMISSION_STRICT`;
  enforce mode with strict `audit` (the new checks are logged as
  would-deny); and strict `off` in either mode (the new checks are neither
  enforced nor counted, so zero counts prove nothing). Codex r1 F2.

Fixed strings (tests match them):

- no-evidence reason: `image %q is registered but has no attestations in Fides (no positive evidence)`
- unpinned reason: today's `image %q is not digest-pinned; Fides cannot verify it`
- suffix on a new-check warning that is a would-deny, after one space;
  it names both settings, so it stays true when `MODE=audit` and
  `STRICT=enforce` (codex r1 F2):
  `(would deny with FIDES_ADMISSION_MODE=enforce and FIDES_ADMISSION_STRICT=enforce)`
- startup, unknown value:
  `admission: FIDES_ADMISSION_STRICT=%q is not audit, enforce or off; using audit`
- startup, enforce with strict `audit` (also unset or unknown):
  `admission: FIDES_ADMISSION_MODE=enforce but FIDES_ADMISSION_STRICT=audit; unpinned images and images without attestations are admitted and logged as would-deny`
- startup, strict `off` (any mode):
  `admission: FIDES_ADMISSION_STRICT=off; unpinned images and images without attestations are not checked and not counted as would-deny`

Not done (smallest safe option): no per-namespace strictness, no outbox
events, no counting of trail-less artifact-level attestations, no
logging of real denials, no swagger change (the wire format is unchanged).

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 enforce + strict enforce denies a registered image with no attestations or no trail, and admits one with passing attestations | step 1 integration test, red before step 3, green after | pre-merge |
| O2 enforce + strict enforce denies an unpinned image | step 1 unit test `TestAdmissionStrictUnpinnedImage`, red before step 3, green after | pre-merge |
| O3 strict unset or off admits everything admitted before; audit mode never denies | step 1 and step 3 tests (strict unset, off, audit + enforce) and the unchanged existing admission tests | pre-merge |
| O4 each would-deny logs check, namespace and image, and increments the per-check counter; docs give the per-namespace query | step 1 integration test asserts all four labels (full log record and `/metrics` delta per check) and zero delta for enforced denials; step 3 `TestReviewWouldDenySurvivesCheckError` (zero for a check error, earlier would-deny kept); step 2 unit test; step 4 greps | pre-merge |
| O5 UPGRADING top section, features section in docs/ and web/, manifest names the variable | step 4 parity script and greps | pre-merge |
| O6 an operator reads would-deny counts per namespace from the deployed server | post-merge item 1: selector finds the server, log read succeeds, a server-side dry-run probe shows up under its namespace; empty output does not count; owner's OK needed | post-merge |

## Steps

1. **Red tests.**
   - `pkg/api/admission_test.go`, after `TestAdmissionAuditAllowsUnpinnedImage`
     (`:66-79`): add `TestAdmissionStrictUnpinnedImage`. Table over
     `FIDES_ADMISSION_MODE` / `FIDES_ADMISSION_STRICT`, one image
     `nginx:latest`, request `namespace` `team-a`, `postReview` (`:18-32`)
     with `newTestServer()` (nil DB is fine, an unpinned image never hits
     the checker). Each case sets `FIDES_ADMISSION_ORG_ID` to a valid
     `uuid.NewString()` as `:67` does; without it `pkg/api/server.go:836-849`
     answers before the reviewer runs (codex r1 F3). Log captured with `log.SetOutput(&buf)` and restored in
     `t.Cleanup` as in `TestWarnAdmissionConfig` (`:187-191`):
     1. enforce / enforce: denied, `Status.Message` contains
        `is not digest-pinned`, 0 would-deny lines.
     2. enforce / unset: allowed, a warning contains the full suffix
        `(would deny with FIDES_ADMISSION_MODE=enforce and FIDES_ADMISSION_STRICT=enforce)`,
        exactly one log line containing
        `admission: would-deny check=unpinned namespace="team-a" image="nginx:latest"`.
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
     - A helper reads `GET /metrics` through `f.handler` and returns the
       value of `fides_admission_would_deny_total{check="<c>"}` for each of
       the four checks (0 when the line is absent). Every subtest below
       reads it before and after and asserts the per-check delta.
     - `malformed` reference: `images.example.invalid/x@sha256:<pass sha>x`
       (a valid 64-hex prefix of the `pass` artifact plus one character;
       codex r1 F1).
     - Subtests, enforce / enforce: `empty` and `no-trail` denied with
       `has no attestations in Fides`; `malformed` denied with
       `is not digest-pinned`; `pass` allowed; `fail` denied with
       `fails Fides compliance`. All four deltas are 0 (an enforced denial
       is not a would-deny).
     - Subtests, enforce / unset: `empty` and `no-trail` allowed with the
       suffix and one log line each,
       `admission: would-deny check=no_evidence namespace="team-a" image="<that image>"`,
       `no_evidence` delta 1 each; `malformed` allowed (its prefix finds
       `pass`, today's verdict), log line with `check=unpinned` and the
       full malformed image, `unpinned` delta 1; `pass` allowed with no
       warnings, all deltas 0.
     - Subtest, enforce / off: `malformed` and `empty` allowed, no warning
       contains `would deny`, no would-deny log line, all deltas 0 (today's
       behaviour).
     - Subtest, audit / unset, one Pod with four images: an unregistered
       `randSHA256()` (shadow), `fail`, `empty`, and `nginx:latest`.
       Allowed; exactly four would-deny log lines, one per check, each
       matching the whole record
       `admission: would-deny check=<c> namespace="team-a" image="<its image>"`;
       each of the four deltas is exactly 1 (codex r1 F4).
   → verify by `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m`
   with `FIDES_TEST_DB_DSN` set (keyword form, Postgres on port 55475).
   Expected red on the unchanged code: unpinned cases 1-4 fail (case 1
   allowed; cases 2-4 have no suffix and no log line); integration
   enforce / enforce `empty`, `no-trail` and `malformed` fail (allowed);
   the enforce / unset cases and the audit four-image case fail (no
   suffix, no log line, no counter). Unpinned case 5, enforce / off,
   `pass` and `fail` pass both before and after.
   Deps: none
   Traps:
   - The test name must contain `Integration` so CI's
     `-run 'Integration|EndToEnd'` (`.github/workflows/go-build.yml:219`)
     selects it; `pkg/admission` is not in that CI command, so DB tests
     live in `pkg/api`.
   - `newRouteAuthFixture` sets `FIDES_RLS_ENABLED=false`; `DBChecker`
     scopes by org in-query, so that is fine.
   - `telemetry.Instance` is global; assert a delta, never an absolute.
   - Use the keyword DSN as CI does (`host=localhost port=55475 user=postgres password=pg dbname=fides sslmode=disable`); the fixture also accepts URL DSNs (`auth_routes_integration_test.go:82-92`).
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
     - New `func pinnedExactly(image string) bool`: true only when the
       text after the first `@sha256:` is exactly 64 lowercase hex
       characters (`extractDigest(image) != ""` and
       `len(image) == strings.Index(image, "@sha256:")+8+64`). Leave
       `extractDigest` (`:87-105`) as is for the DB lookup.
     - `:131-167` `Evaluate`: one local helper decides each failed check.
       Old checks (`shadow` `:153-154`, `noncompliant` `:155-156`) deny in
       enforce mode, else warn with today's text and record a would-deny.
       New checks (`unpinned`: `!pinnedExactly(img)`, decided before the
       lookup at `:139-143`; the loop still `continue`s only when
       `extractDigest` is `""`, so a malformed reference with a valid
       prefix is still looked up for the old checks; `no_evidence` as a new
       `case st.Registered && st.Compliant && !st.Attested`) are skipped
       under `StrictOff` (an unpinned image then gets today's warning
       only); deny when mode is enforce and strict is enforce; otherwise
       warn with the reason plus the suffix and record a would-deny. The
       check-error path (`:144-151`) keeps its verdicts, but its enforce
       early return (`:147`) and the final denial (`:161-163`) both carry
       the would-denies collected so far in `Decision.WouldDeny`. Update the doc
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
     - `WarnAdmissionConfig` (`:779-791`): D6's three log lines.
   - `pkg/admission/admission_test.go`: `fakeChecker` entries gain
     `Attested: true` where the test means "good"
     (`:54`, `:100`). Add `TestParseStrict` and `TestEvaluateStrictMatrix`
     (table over mode × strict × {`nginx:latest`, malformed
     `r@sha256:<64 hex>x`, zero-evidence, good}, checking `Allowed`, the
     message or warning text, and `WouldDeny`; the malformed reference
     under `off` behaves as today: looked up, no `unpinned`). Add
     `TestReviewWouldDenySurvivesCheckError`: an `errChecker` that fails
     for one digest; enforce / audit with images `nginx:latest` then the
     failing digest. `Review` denies with `compliance check failed`;
     exactly one would-deny log line (`check=unpinned`), the `unpinned`
     counter rises by 1 and the other three by 0 (codex r1 F4). Keep
     `TestEvaluateUnpinnedImageWarnsNotDenied` (`:87-96`): default strict
     still allows.
   - `pkg/api/admission_test.go`: add `TestWarnAdmissionConfigStrict`
     (enforce + unset → the strict-audit line only; enforce + enforce →
     none; audit + `bogus` → the unknown-value line only; enforce + off and
     audit + off → the strict-off line only, never the "logged as
     would-deny" line; codex r1 F2).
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
     `off` and a rollout; audit mode never denies; under `off` the new
     checks are not counted, so zero counts are only meaningful with
     `audit`.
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
     set -o pipefail
     kubectl -n fides get pods -l app=fides-server -o name | grep -q . \
       || { echo "selector matches no Fides server" >&2; exit 1; }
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

     and the rollout order (spec "Rollout order"). State that no output
     means "no would-denies" only when the selector check passed, `kubectl
     logs` succeeded (under `pipefail` a `grep` with no match exits 1, so
     check the `kubectl` error text) and `STRICT` was `audit`; suggest the dry-run probe
     from post-merge item 1 to confirm the pipeline end to end. Note under the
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

1. After the CI deploy to sarc-aws, only with the owner's OK. O6 stays
   open (not ticked) unless every check below passes; empty output never
   counts as proof (codex r1 F5).
   1. The webhook is installed:
      `kubectl get validatingwebhookconfiguration fides-image-compliance`
      exits 0, and `FIDES_ADMISSION_STRICT` on the server is unset or
      `audit`. If not, O6 stays pending.
   2. The selector finds the server: `kubectl -n fides get pods -l <selector> -o name`
      lists at least one pod.
   3. Probe, which creates nothing: in a namespace labelled
      `fides-admission=enforce`,
      `kubectl -n <ns> run fides-o6-probe --image=busybox:latest --restart=Never --dry-run=server`.
      Server-side dry-run calls the webhook (`sideEffects: None`); the
      response carries the unpinned warning with the would-deny suffix.
   4. The documented query (with `set -o pipefail`) exits 0 and lists a
      `check=unpinned namespace="<ns>"` row with a count of at least 1.
   Do not change `FIDES_ADMISSION_STRICT` there without the owner.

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

- 1: pkg/api/admission_evidence_integration_test.go
- 1: pkg/api/admission_test.go
- 1: `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m` (unchanged code, postgres:15-alpine on 55475, keyword DSN) → FAIL as planned: TestAdmissionStrictUnpinnedImage cases 1-4 fail (enforce/enforce allowed; enforce/unset, enforce/bogus, audit/enforce: no suffix, 0 would-deny lines), case 5 passes; integration enforce/enforce empty, no-trail, malformed FAIL (allowed), pass and fail PASS; enforce/unset empty, no-trail, malformed FAIL (no suffix, counter +0, no log line), pass PASS; enforce/off PASS; audit/unset four-images FAIL (all four counters +0, 0 of 4 log lines)
- 2: pkg/telemetry/telemetry.go
- 2: `go test ./pkg/telemetry/ -count=1` → ok (TestAdmissionWouldDenyCounter)
- 3 red: `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m` (before step 3) → FAIL on the cases listed under step 1
- 3: pkg/admission/admission.go
- 3: pkg/admission/checker.go
- 3: pkg/api/server.go
- 3: `go test ./pkg/admission/ ./pkg/api/ ./pkg/telemetry/ -count=1` → ok, ok, ok (TestParseStrict, TestEvaluateStrictMatrix, TestReviewWouldDenySurvivesCheckError, TestWarnAdmissionConfigStrict)
- 3: `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m` → PASS, 18 PASS lines, 0 FAIL
- 4: docs/UPGRADING.md
- 4: docs/features.md
- 4: web/features.md
- 4: kubernetes/admission-webhook.example.yaml
- 4: `bash scripts/check-docs-web-parity.sh` → "docs/ and web/ document the same sections." rc 0; `grep -c 'FIDES_ADMISSION_STRICT' docs/UPGRADING.md docs/features.md web/features.md kubernetes/admission-webhook.example.yaml` → 5, 5, 5, 2; `grep -n -E '^## (Admission: positive evidence|Admission webhook)' docs/UPGRADING.md` → 10, 44; `grep -c '^## 28. Kubernetes admission webhook' docs/features.md web/features.md` → 1, 1; `markdownlint-cli2 docs/UPGRADING.md docs/features.md web/features.md` → 0 errors; `yq -e . kubernetes/admission-webhook.example.yaml` → ok
- 5: `go build ./... && go vet ./...` → rc 0; `go test -p 1 -count=1 ./...` → rc 0, all packages ok
- 5: `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m` (keyword DSN, postgres:15-alpine -c fsync=off on 55475) → all 5 packages ok, 697 PASS, 0 FAIL, 0 SKIP
- 5: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high -quiet ./...` → rc 0, no issues
- O1: `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m` → PASS (enforce/enforce empty and no-trail denied, pass allowed, fail denied)
- O2: `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m` → PASS (TestAdmissionStrictUnpinnedImage enforce/enforce denied; integration malformed denied)
- O3: `go test ./pkg/admission/ ./pkg/api/ -count=1` → ok (strict unset, off and audit+enforce cases admit; existing admission tests unchanged and green)
- O4: `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence)$' -count=1 -v -timeout 30m` → PASS (audit four-images: one full log record and +1 per check; enforced denials +0); `go test ./pkg/admission/ -run TestReviewWouldDenySurvivesCheckError -count=1` → ok
- O5: `bash scripts/check-docs-web-parity.sh` → rc 0
- 3: `go test ./pkg/admission/ -count=2` → ok (codex-diff r1 F1 warning assertion, F3 numeric delta survives a second iteration)
- 1: `go test -p 1 ./pkg/api/ -run '^(TestAdmissionStrictUnpinnedImage|TestIntegrationAdmissionPositiveEvidence|TestWarnAdmissionConfigStrict)$' -count=1 -v -timeout 30m` (postgres:15-alpine on `127.0.0.1::5432`, port from `docker port`) → PASS, 21 PASS lines, 0 FAIL, incl. enforce//malformed-fail and enforce/off/malformed-fail
- 1: mutation (malformed references skip the lookup), same integration test → FAIL on enforce//malformed-fail and enforce/off/malformed-fail; mutation reverted
- 3: `go test ./pkg/admission/ ./pkg/api/ ./pkg/telemetry/ -count=1` (with FIDES_TEST_DB_DSN) → ok, ok, ok
- 4: `bash scripts/check-docs-web-parity.sh` → rc 0; `markdownlint-cli2 docs/UPGRADING.md` → 0 errors

## Review triage

- codex r1: 5 findings
- codex r1 F1 [blocker] the unpinned check reuses `extractDigest`, which accepts a valid 64-hex prefix plus trailing characters (`admission.go:95-98`) => fixed (plan: D1 exact-match `pinnedExactly` for the strict check, lookup keeps `extractDigest` so old verdicts are unchanged; malformed-reference cases in enforce, audit and off in steps 1 and 3)
- codex r1 F2 [blocker] the startup line said strict `off` logs would-denies, and the suffix was wrong under `MODE=audit` + `STRICT=enforce` => fixed (plan: D6 separate strict-audit and strict-off startup lines, tested; suffix names both settings; docs say zero counts mean nothing under `off`)
- codex r1 F3 the handler red test omitted `FIDES_ADMISSION_ORG_ID`, so `server.go:836` would answer first => fixed (plan: step 1 sets a valid UUID per case, as `admission_test.go:67` does)
- codex r1 F4 O4 checked only `no_evidence` and the namespace, not all four labels or the image, and the enforce early return at `admission.go:147` would drop earlier would-denies => fixed (plan: audit four-image subtest asserts each full log record and a delta of 1 per check, enforced denials assert 0; D3 keeps would-denies on the early return and final denial; step 3 `TestReviewWouldDenySurvivesCheckError`)
- codex r1 F5 O6 accepted empty query output as proof => fixed (plan: post-merge checks the webhook, the selector and the log read, then a `--dry-run=server` probe must appear under its namespace; otherwise O6 stays open; docs query checks the selector and uses `pipefail`)
- codex-diff r1: 4 findings
- codex-diff r1 F1 the enforce early return on a lookup error dropped the warnings of earlier images => fixed (pkg/admission/admission.go, pkg/admission/admission_test.go)
- codex-diff r1 F2 malformed-reference tests used a passing digest, so a skipped lookup would look the same => fixed (pkg/api/admission_evidence_integration_test.go: malformed-fail cases under strict audit and off; a skip-lookup mutation fails them)
- codex-diff r1 F3 the check-error test asserted an absolute counter value, failing with -count=2 => fixed (pkg/admission/admission_test.go)
- codex-diff r1 F4 UPGRADING said to watch the counter per namespace, but it has only a check label => fixed (docs/UPGRADING.md)
