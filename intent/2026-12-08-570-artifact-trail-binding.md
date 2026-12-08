---
status: approved
issue: 570
author: olafkfreund
---

# Intent: Stop artifacts moving between trails

## Problem

An artifact digest is bound to one trail through `artifacts.trail_id`.
Re-reporting the same digest, which `POST /api/v1/artifacts` accepts as
`handleReportArtifact` (`pkg/api/artifact_handlers.go:25`), silently rewrites
that binding. When the insert conflicts on the `sha256` primary key, the
handler runs
`UPDATE artifacts SET trail_id = $1 WHERE sha256 = $2 AND org_id = $3`
(`artifact_handlers.go:80`) for any trail in the caller's org, or for no
trail at all.

That binding is what the server trusts when it judges a digest:

| Reader | What it decides from `artifacts.trail_id` |
|---|---|
| `pkg/admission/checker.go:34` | admit or deny an image at the Kubernetes admission webhook |
| `pkg/api/compliance_handlers.go:34` | the compliance answer for a digest |
| `pkg/api/ingest_handlers.go:369` | which trail an attestation posted by `artifact_sha256` lands on |
| `pkg/api/cra_cases.go:298`, `pkg/api/impact.go:270` | which flow a CRA case or an impact row belongs to |
| `pkg/api/audit.go:48`, `pkg/api/evidence_bundle.go:36`, `pkg/api/signed_audit.go:218` | which artifacts an audit pack or evidence bundle lists |

So a caller with a Writer key can take an image whose own trail is failing,
re-report its digest into a clean trail, and admission and the compliance API
then pass it. The audit pack of the original trail stops listing it. Nothing
records that the binding changed. A report without `trail_id` also clears an
existing binding, which makes the digest look unbound.

## Proposed outcome

- Reporting a digest that is already bound to trail A into a different trail
  B returns **409** and changes nothing. The response names the trail the
  digest is bound to, so the pipeline's operator can see why.
- Reporting the same digest into the same trail again stays idempotent and
  succeeds, as it does today. That covers retries and `fides` outbox replays
  (#526).
- A report without `trail_id` never clears an existing binding.
- Admission, compliance and the audit packs keep reading the one binding,
  which no longer changes once it is set.

## Affected users and systems

- `pkg/api/artifact_handlers.go` (`handleReportArtifact`) and its tests.
- CI pipelines that run `fides artifact report` (`cmd/cli/provenance.go:125`).
  They are affected only when they report a digest that is already bound to
  another trail.
- The OpenAPI entry for `POST /api/v1/artifacts` and `docs/UPGRADING.md`.
- Deployed tenants on sarc-aws: the change applies on the next deploy. It
  does not touch stored rows.

## Constraints

- Not breaking for same-trail retries, replays or first reports (#576 lists
  this issue as non-breaking).
- The org scoping of the existing `UPDATE` stays: a digest owned by another
  tenant still returns 409 with no detail about that tenant.
- No new table and no migration unless the spec shows one is needed.
- The 409 must be decided inside the same statement or transaction as the
  write, so two concurrent reports cannot both "win".
- Stored bindings that were already moved cannot be detected afterwards,
  because there is no history. This issue stops new moves; it does not audit
  old ones.

## Open questions

1. **The same digest from a new commit.** A reproducible build, or a commit
   that changes only docs, produces the same image digest in a new trail.
   Today that silently moves the binding. After this change it returns 409,
   and the pipeline fails at `fides artifact report`. Options:
   - (a) **409, and the CLI prints the bound trail.** The pipeline must skip
     the report or attest against the existing trail. This is the strict
     reading of #570. **Recommended**: a digest's evidence stays with the
     trail that built it.
   - (b) Return 200 with the existing binding unchanged and a warning. This
     is softer, but a pipeline then reports into trail B, and its evidence
     silently lands on trail A.
   - (c) Allow many trails per digest (a join table). This is a larger
     change to every reader above. Out of scope here.
2. **A digest reported first without a trail.** Should a later report be
   allowed to bind it to a trail once? **Recommended: yes**, a single
   NULL → trail binding is allowed, and every later change is refused.
