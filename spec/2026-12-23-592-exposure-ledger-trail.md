---
status: approved
issue: 592
intent: intent/2026-12-23-592-exposure-ledger-trail.md
---

# Spec: Exposure ledger trail (vuln-exposure)

## Design

The #585 job calls one new function next to each of its three
`events.Enqueue` calls. It writes an attestation in the same tenant
transaction. No migration: `flows(org_id, name)` and `trails(flow_id, name)`
are already unique (`0001_init.sql`), so number 0044 stays free.

### Decisions

- **D1 Reserved type.** `vuln-exposure` joins `reservedAttestationTypes`
  (`pkg/api/reserved_types.go`).
- **D2 Ledger trail.** Flow `fides-exposure`, trail `exposure-ledger`,
  `git_commit = ''`, created on first use with `ON CONFLICT DO NOTHING` under
  `pg_advisory_xact_lock(hashtext('fides-exposure-trail-' || org))`. The lock
  is taken only when something must be created, so a read does not wait for a
  running job.
- **D3 Segments.** The signed pack refuses a trail over 10 000 attestations or
  32 MiB (`pkg/api/signed_audit.go:31,176-181`). One trail that grows for ever
  would stop exporting. When the current segment holds 5 000 attestations the
  next transition starts `exposure-ledger-000002`, then `-000003`. The first
  record of a new segment carries `previous_trail_id` and
  `previous_chain_head`, so a missing segment is visible.
- **D4 Writer.** A free function over `*sql.Tx` that calls `insertAttestation`
  (`pkg/api/attestation_chain.go:44`) with `ingestOrg = nil` and empty
  evidence inputs, so `signed_by` is null. `matchOrg` stays a free function.
  Its input is the `events.Exposure` the job already builds, plus the state
  row and one finding row read by id.
- **D5 Payload.** The keys in the issue, plus `opened_at` (duration stays
  provable for episodes opened before this shipped) and `finding_status`
  (`open`, `resolved` or `withdrawn`), so a `closed` record does not read as
  "fixed" when the advisory was withdrawn. `tier` is `production`, `staging`,
  `dev` or `""`. `aliases` is always an array.
- **D6 Snapshot.** `snapshot_id` is the state row's `last_snapshot_id`; for
  `closed` it is the environment's newest snapshot, the one that showed the
  service gone or changed.
- **D7 Attestation row.** `artifact_sha256` column stays NULL (the digest is
  in the hashed payload): a set column would pull the record into artifact
  views and pack artifacts, and `artifacts.sha256` is global across tenants.
  `Name` is clamped to 100 bytes with `clampBytes`; the column is
  `VARCHAR(100)` and an overflow would roll back the tenant's run every time.
  `is_compliant = true`, with a comment: a record, not a verdict.
- **D8 One transaction.** A ledger failure returns an error from `matchOrg`;
  state, findings and events roll back with it.
- **D9 Clients write nothing on the ledger.** `POST /api/v1/attestations`,
  `attest_fetch`, `verify-branch-protection` and the ServiceNow change record
  answer 403 for a trail in the `fides-exposure` flow, and
  `POST /api/v1/trails` answers 403 for that flow. Without this a Writer key
  could add records to the pack or create a later segment name. Anchoring
  stays allowed.
- **D10 No compliance effect.** `vuln-exposure` rows are left out of the
  console check counts and recent list, the compliance rate metric and the
  weekly compliance correlation. An opened exposure must not count as a
  passing check.
- **D11 No status noise.** `insertAttestation` does not enqueue
  `trail.changed` for this type: the trail has no commit, and unfiltered
  webhooks would get a second message per transition.
- **D12 API.** `GET /api/v1/exposure/ledger` returns `flow_id`, `trail_id`
  (current segment), `count` (all `vuln-exposure` rows) and `trails`
  (`trail_id`, `name`, `count` per segment). It creates the flow and first
  trail if missing, as the issue asks.
- **D13 Export.** The existing
  `GET /api/v1/trails/{id}/signed-audit-pack`. No new export path.
- **D14 No new switch.** Writing follows `FIDES_EXPOSURE_MATCH_ENABLED`
  (default off). A second switch would allow gaps in the ledger.

### Docs

A "Proof of exposure" section in `docs/verifying-a-fides-audit-pack.md` and
its `web/` copy (no exposure guide exists yet; #588 may move it), a line in
`docs/features.md` and `web/features.md`, the reserved-type table and a top
note in `docs/UPGRADING.md`.

## Alternatives rejected

- **One unbounded trail.** Export fails past the pack limit (D3).
- **Raise the pack limits.** Changes the audit pack format bounds and the
  verifier for every trail.
- **Records on the build trail.** Flips build verdicts (`change_gate.go`).
- **A `*Server` method for `matchOrg`.** `insertAttestation` needs only a
  transaction.
- **Write the ledger from the event outbox.** Asynchronous: state and evidence
  could disagree.
- **A separate switch.** See D14.

## Risks

- **R1 Times are the server's.** `at` is inside the chain hash, but
  independent proof of time needs a timestamp anchor. The docs say so.
- **R2 A write bug stops matching** for that tenant until fixed (D8). This is
  the intended order: no state without evidence.
- **R3 Missing history.** Episodes opened before this shipped have no
  `opened` record; their later records carry `opened_at`.
- **R4 First run burst.** One attestation per current exposure, in one
  transaction, over several segments for a large tenant.
- **R5 Existing flow.** A tenant flow already named `fides-exposure` is
  adopted and becomes read-only for clients. UPGRADING gives the query.
- **R6 One detail row.** With several purls of one package name the record
  carries one of them.
- **R7 Admin renames** the flow: a new ledger starts; old trails remain.

## Verification

Integration tests on Postgres for the three transitions, idempotency, rollback,
segment roll-over, the client refusals, the unchanged gate and counts, and the
signed pack with a tampered chain (`plan/`, Tests).
