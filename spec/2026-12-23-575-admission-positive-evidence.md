---
status: approved
issue: 575
intent: intent/2026-12-23-575-admission-positive-evidence.md
---

# Spec: Admission requires positive evidence and digest pinning

## Design

### Decisions

- **D1. Two new checks.**
  - `no_evidence`: a registered image whose trail has zero attestations,
    or whose artifact has no trail, fails. `DBChecker.CheckImage`
    (`pkg/admission/checker.go:44-56`) already counts the trail's
    attestations; it also sets a new `ImageStatus.Attested = total > 0`
    (false when there is no trail). `Compliant` keeps its meaning (no
    failing attestation), so the old check is untouched. No SQL change.
  - `unpinned`: an image reference whose text after the first
    `@sha256:` is not exactly 64 lowercase hex characters fails.
    `extractDigest` (`pkg/admission/admission.go:87-105`) accepts a valid
    64-character prefix followed by anything (`:95-98`), so the strict
    check uses a new exact test. The database lookup keeps
    `extractDigest`, so the old checks still judge such a reference by its
    prefix, as today; only the new check flags it (codex r1 F1).
  - With both enforced, admission needs at least one attestation, all
    passing (the existing non-compliant check), on a digest-pinned image.
- **D2. Staged rollout with one new setting.** The existing single
  `FIDES_ADMISSION_MODE` (`pkg/api/server.go:831-834`) cannot express
  "enforce the old rules, audit the new ones": every current enforce user
  would start denying on upgrade. So add one env var,
  `FIDES_ADMISSION_STRICT=audit|enforce|off`, read per review like the
  mode:

  | `MODE` | `STRICT` | old checks | new checks |
  | ------ | -------- | ---------- | ---------- |
  | enforce | enforce | deny | deny |
  | enforce | audit (default) | deny | would-deny |
  | audit | audit or enforce | would-deny | would-deny |
  | any | off | as today | skipped (today's behaviour) |

  - Unset, empty or unknown values mean `audit`; an unknown value also
    logs a startup warning. So upgrading never starts denying (O3).
  - Audit mode never denies, whatever `STRICT` says.
  - `off` is exactly today's behaviour for the new checks: an unpinned
    image keeps today's warning, a zero-evidence image passes silently.
  - The Go side: `admission.Strict` type with `StrictAudit`,
    `StrictEnforce`, `StrictOff`, a `ParseStrict(string) (Strict, bool)`
    helper, and a `Reviewer.Strict` field whose zero value behaves as
    `audit`.
- **D3. Measuring would-be denials.**
  - A would-deny is any failed check that does not deny: the new checks
    under `STRICT=audit`, and every check (shadow, non-compliant,
    unpinned, no-evidence) in audit mode. A check that errors is not a
    would-deny (it is already a warning in audit mode and a denial in
    enforce mode), and neither is a check that denies. Would-denies
    recorded for earlier images in the same review are kept when a later
    image denies the Pod, including the enforce-mode early return on a
    check error (`pkg/admission/admission.go:146-148`) (codex r1 F4).
  - Each would-deny keeps its admission warning (returned to the client as
    today) and adds:
    - one log line,
      `admission: would-deny check=<check> namespace="<ns>" image="<image>"`,
      with `%q` quoting so a crafted namespace or image cannot forge lines;
    - one increment of `fides_admission_would_deny_total{check="<check>"}`
      on `/metrics` (`pkg/telemetry/telemetry.go:81-122`). The label set
      is the four fixed check names, never the namespace: the webhook can
      be unauthenticated, so a namespace label would be unbounded.
  - `Evaluate` returns the would-denies in a new `Decision.WouldDeny`
    slice; `Review` (`pkg/admission/admission.go:170-188`) has the
    namespace (`AdmissionRequest.Namespace`, `:38`) and does the logging
    and counting.
  - Per-namespace counts come from the log lines. The docs give a
    `kubectl logs` pipeline and a CloudWatch Logs Insights query.
  - The new-check warnings end with
    `(would deny with FIDES_ADMISSION_MODE=enforce and FIDES_ADMISSION_STRICT=enforce)`
    so `kubectl` users see why. It names both settings, so it stays true
    in audit mode with `STRICT=enforce` (codex r1 F2).
- **D4. Independent of PR #598 (#570).** Base on `origin/main`. #570
  changes how an artifact gets its trail, not how admission reads it;
  this change only reads the same `artifacts.trail_id` and attestation
  counts.
- **D5. Docs.**
  - A new top section in `docs/UPGRADING.md` (no `web/` copy exists).
  - A new `## 28. Kubernetes admission webhook` section in
    `docs/features.md` and `web/features.md`, the webhook's first guide:
    modes, the strict table, the would-deny log and counter, the
    per-namespace query and the rollout order.
  - `kubernetes/admission-webhook.example.yaml` prerequisites name the
    new variable.
- **D6. Startup warnings** (smallest option, in the existing
  `WarnAdmissionConfig`, `pkg/api/server.go:779-791`), three lines:
  - an unknown `FIDES_ADMISSION_STRICT` value (treated as `audit`);
  - enforce mode with strict `audit`: the new checks are admitted and
    logged as would-deny;
  - strict `off` in either mode: the new checks are neither enforced nor
    counted, so zero would-deny counts prove nothing (codex r1 F2).

### Rollout order (documented for operators)

1. Upgrade. Nothing changes except new warnings, log lines and the
   counter.
2. Watch the would-deny counts per namespace; pin images by digest and
   record evidence for every image that shows up.
3. Set `FIDES_ADMISSION_STRICT=enforce` once the counts for the gated
   namespaces reach zero. Scope is the Fides deployment (one tenant per
   server, `FIDES_ADMISSION_ORG_ID`); per-namespace scope is the existing
   `fides-admission=enforce` namespace label.
4. Rollback at any time: set `FIDES_ADMISSION_STRICT=audit` (or `off`)
   and roll the server out again; no data to undo.

## Alternatives rejected

- **Change enforce mode in place, no new setting.** Breaks every current
  enforce deployment on upgrade; violates the constraint.
- **Two per-check switches** (`..._REQUIRE_DIGEST`, `..._REQUIRE_EVIDENCE`).
  Doubles the configuration for no stated need; both checks ship and are
  rolled out together.
- **Per-namespace strictness** (a namespace label or annotation read by
  the webhook). Needs the webhook to read Namespace objects (RBAC, an API
  client) or a second webhook path. The existing namespace opt-in label
  already scopes the gate.
- **A namespace label on the counter.** Unbounded cardinality on an
  endpoint that may be unauthenticated. The log line carries the
  namespace instead.
- **Outbox events for would-denies.** Would write to the database on every
  admission review, which today never writes (asserted by
  `checkAdmission`, `pkg/api/auth_routes_integration_test.go:717-719`).
- **Counting artifact-level attestations** (`attestations.artifact_sha256`
  with no trail). D1 is scoped to the trail, as today's compliance check
  is; changing what counts as evidence is a separate decision.

## Risks

- **Operators set `STRICT=enforce` early.** Unpinned system images (e.g.
  add-ons pulled by tag) in gated namespaces would be denied. Mitigated by
  the default, the startup log, the rollout order and the per-namespace
  query. Rollback is one env change and a rollout.
- **Log volume.** One line per would-deny per review. Pod creates are not
  hot paths, and audit mode already returns the same warnings; acceptable.
  While the token is unset, an anonymous caller can already make the
  server log; this adds one line per crafted request, no new exposure.
- **Merge conflicts.** `docs/UPGRADING.md` top and `docs/features.md`
  section numbering may clash with other wave branches (#571-#574); the
  lead resolves at merge. `pkg/telemetry/telemetry.go` may be touched by
  another branch.
- **sarc-aws.** Only the CI deploy; the default changes no verdict there.

## Verification

- O1: integration test through the real router, enforce + strict enforce:
  a registered image with a zero-attestation trail and one with no trail
  are denied with the no-evidence reason; one with a passing attestation
  is admitted; one with a failing attestation is still denied (old check).
  Red before the change (the first two are admitted).
- O2: unit test through `handleAdmissionValidate`, enforce + strict
  enforce: an unpinned image is denied. Red before the change.
- O3: the same tests with strict unset and `off`, and audit mode with
  strict enforce: all admitted; the existing admission tests stay green.
- O4: the tests capture the log output and read `/metrics`: one
  `admission: would-deny check=… namespace="…"` line and the counter
  incremented per would-deny.
- O5: `bash scripts/check-docs-web-parity.sh` exit 0, plus greps for the
  new headings and the variable name in each file.
- O6: post-merge, with the owner's OK: confirm the webhook is installed
  and strict is `audit`, the selector finds the server and the log read
  succeeds, then send a `kubectl run --dry-run=server` probe with an
  unpinned image in a gated namespace and see its would-deny under that
  namespace in the documented query. Empty output is not proof; if the
  webhook is absent or the probe cannot be observed, O6 stays open
  (codex r1 F5).
