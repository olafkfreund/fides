---
layout: default
---

# Exposure: what vulnerable software runs where

## What Exposure answers

- Which open vulnerabilities do my artifacts have, and where do they run or
  where did they run? `GET /api/v1/exposure`
- How much of what runs now can Fides judge? `GET /api/v1/exposure/coverage`
- Which artifacts contain a package? `GET /api/v1/exposure/packages`

All three are read-only, scoped to your organisation, and open to any role.

## How data gets in

- **Scanner attestations** (Trivy, Snyk, SARIF, Grype) record findings. See
  [Scanner integration](scanner-integration.md).
- **SBOM attestations** record the components of an artifact. A component needs
  a package URL (purl) to be matched or judged.
- **Environment snapshots** record what runs.
- **Feeds** (`FIDES_VULN_FEEDS`) import CISA KEV, FIRST EPSS and OSV advisories.
- **Exposure matching** (`FIDES_EXPOSURE_MATCH_ENABLED=true`) matches SBOM
  components against OSV and records when a vulnerable package started and
  stopped running.

Both switches are off by default. The API works without them and then answers
from recorded scans and snapshots only.

## The exposure list

Each item is one vulnerability in one package of one artifact. Rows from several
scanners are merged under the CVE id. `severity`, `vuln_id`, `installed`,
`fixed` and `purl` come from the OSV row when there is one, else from the most
severe row. `max_severity` is the highest across sources and `severity_sources`
shows each one. `accepted` and `accepted_by` come from
[risk acceptances](#accepting-risk); each entry of `exposures` also has its own
`accepted`.

| Parameter | Meaning |
|---|---|
| `vuln` | A vulnerability id or alias |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `UNKNOWN`; matches `max_severity` exactly |
| `kev` | `true` or `false`: in the CISA known-exploited catalogue |
| `fixable` | `true` or `false`: a fixed version is known |
| `environment` | Environment UUID |
| `tier` | `production`, `staging` or `dev` |
| `running` | `true` or `false` |
| `accepted` | `true` or `false`: covered by an active risk acceptance |
| `sla` | `breached`: an entry is past its [remediation SLA](#remediation-slas) |

`environment`, `tier` and `running` must all hold on the same entry of
`exposures`. With any of them, `accepted` and `sla` must hold on that same entry
too; with none, `accepted` applies to the item and `sla` to any of its entries.
The array itself is not trimmed. A bad value answers 400. The list
is paged with `limit` and the `Link` header.

### Running, `opened_at` and VEX

An artifact counts as running where an environment's latest snapshot holds it,
or where an open exposure episode names it. An entry taken from a snapshot only,
with no episode, has `opened_at: null`. Entries that closed in the last 90 days
are listed with `closed_at`.

Findings suppressed by a VEX statement are left out. The latest, most specific
statement decides, also when `FIDES_VEX_V2_ENABLED` is off, so this list can
differ from `fides impact`.

## Accepting risk

An admin can accept a vulnerability until a date. This marks findings, it never
hides them, and it waives no control. It is not VEX: VEX says "not affected",
an acceptance says "affected, and we accept it for now".

```bash
fides exception create --vuln CVE-2026-1234 --reason "no fix yet" \
  --approved-by ciso --days 30 --package pkg:npm/lodash --env <environment-uuid>
```

The API is `POST /api/v1/exceptions` with `vuln_id`, and `approved_by` and an
expiry are required. Revoke it like any other exception.

- **Vulnerability.** `vuln_id` matches, case-sensitively, the id or an alias of
  any finding in the item.
- **Package.** `package_purl` has no version, qualifiers or subpath. It matches
  when the item's findings carry at least one purl and all of them are that one.
  Findings without a purl (Snyk) do not block it.
- **Environment.** `environment_id` limits it to one environment. Each entry of
  `exposures` has its own `accepted`. The item is `accepted` when every running
  entry is; with nothing running, only an acceptance without an environment
  counts. `accepted_by` lists every active acceptance that covers any part of
  the item, so it can be non-empty while `accepted` is `false`.
- **Expiry.** An expired or revoked acceptance stops counting at once.

### Importing a .snyk file

```bash
fides exception import-snyk --file .snyk --approved-by ciso --reason-prefix SEC-12
```

Each ignore becomes one acceptance per id and path, for any package and any
environment. A path other than `*` is **widened**: the path does not name a
package, so the id is accepted everywhere. The reason gets a `[path: ...]`
prefix and the response warns. Ignores without a future expiry or without a
reason are skipped, because nothing is invented. An entry already imported is
skipped too, so re-importing does not undo a revoke.

## Coverage and what unknown means

| Field | Meaning |
|---|---|
| `running_digests` | Distinct digests in the latest snapshots |
| `with_sbom` | Those with at least one component that has a purl |
| `without_sbom` | The rest: Fides cannot match them |
| `third_party` | Running digests Fides has no artifact for (part of `without_sbom`) |
| `unsupported_components` | Purls of running artifacts that no feed ecosystem covers |
| `feeds` | Revision and import time of each feed |
| `last_match_at` | When exposure matching last ran; `null` means never |

No finding for an artifact without an SBOM or a scan means **unknown**, not safe.

## Package lookup

`purl` starts with `pkg:` and may name a version. `below` keeps components with a
lower semantic version. A component whose version cannot be compared is kept, with
a warning. VEX does not apply: this is inventory. `running_now` lists the live
environments and `ever_ran` every environment that ever reported the artifact,
archived ones included. At most 1000 artifacts are returned, then `truncated` is
`true`.

## Remediation SLAs

An SLA is a number of days per severity. Nothing is set by default, and there is
no feature switch: an organisation without settings has no SLAs.

- `GET /api/v1/exposure/slas` (any role) returns `critical_days`, `high_days`,
  `medium_days` and `low_days`; `null` means no SLA.
- `PUT /api/v1/exposure/slas` (admin) replaces all four. Each key must be
  present, with `null` or a whole number from 1 to 3650. Anything else answers
  400 and changes nothing.

Read-only API keys get 403 on both routes, but still see `sla` in the list.

### The clock

Each entry of `exposures` has its own clock:

- It runs only for an episode (`opened_at` is set) in an environment whose tier
  is now `production`.
- `first_known` is when your organisation first recorded the vulnerability in
  that package name, under any of its ids, from any source and in any status.
- `clock_start` is the later of `opened_at` and `first_known`, and `due_at` is
  `clock_start` plus 24 hours per day. A rebuild that keeps the service running
  the vulnerable package does not restart it.
- The days come from the item's `max_severity`. `UNKNOWN`, or a severity
  without days, has no SLA.
- `state` is `open` or `breached` while the episode is open, and `met` or
  `missed` once it is closed.
- `published_at` is the advisory's publication date, when the OSV feed has it.
  It is shown only and never moves the clock.

Nothing derived is stored, so changing the settings or a severity moves `due_at`.

Example: a service has run a package for 180 days, the vulnerability became
known 2 days ago, and `critical_days` is 7. The clock started 2 days ago, so the
entry is `open` and due in 5 days.

```json
"sla": {"days": 7, "published_at": null, "first_known": "2026-12-21T09:00:00Z",
  "clock_start": "2026-12-21T09:00:00Z", "due_at": "2026-12-28T09:00:00Z", "state": "open"}
```

`sla: null` means no SLA applies. It does **not** mean "within SLA". Episodes
exist only when exposure matching runs (`FIDES_EXPOSURE_MATCH_ENABLED=true`);
without it every `sla` is `null`.

`GET /api/v1/exposure?sla=breached` keeps the items with a breached entry. It is
the only accepted value, and it must hold on the same entry as `environment`,
`tier` and `running`.

Keep in mind:

- On the first matching run, `opened_at` is when Fides first saw the exposure,
  not the real deployment time.
- A service that is missing from one snapshot closes its episode; the next one
  starts a new clock.
- An environment marked `production` later keeps the older `opened_at` of its
  episodes, which can be breached at once.
- Scanners that name a package differently give separate items and clocks.
  Findings without a purl open no episode, so they have no SLA.

## Limits

- A closed episode keeps only its last digest. Use `ever_ran` for the history of
  an older build.
- The list is computed per request, so an item may repeat or be skipped between
  pages when a new scan arrives.

## CLI examples

```bash
fides exposure --severity CRITICAL --tier production --running true
fides exposure --accepted false --running true
fides exposure coverage
fides exposure package --purl pkg:npm/lodash --below 4.17.21
fides exposure slas
fides exposure slas set --critical 7 --high 30 --medium 90 --low 0   # 0 = no SLA
fides exposure --sla breached
```

The [MCP server](mcp-server.md) has the same three reads as `get_exposure`,
`get_exposure_coverage` and `find_package_exposure`.

## Notifications

Exposure events go through the outbox dispatcher. They exist only with
`FIDES_EXPOSURE_MATCH_ENABLED=true`, and are delivered only with
`FIDES_EVENTS_ENABLED=true`. Slack and ServiceNow also need the tenant's own
configuration.

| Event | Slack | ServiceNow | Webhooks, SIEM |
|---|---|---|---|
| `exposure.opened` | yes | no | yes |
| `exposure.kev_listed` | yes | yes | yes |
| `exposure.closed` | yes | no | yes |
| `cra.candidate.opened` | yes | yes | yes |
| `cra.candidate.new_exposure` | yes | no | yes |

Webhook and SIEM payloads carry the package name. Slack and ServiceNow do not.

ServiceNow receives one `em_event` with severity `2`. Fides does not close it
when the exposure ends, so close the alert by hand.

The three `exposure.*` events share one payload: `exposure_id`,
`environment_id`, `environment`, `tier`, `service`, `vuln_id`, `package`,
`artifact_sha256`, `kev`, `at`, `opened_at` and, once closed, `closed_at`.

The `cra.candidate.opened` payload is `candidate_id`, `vuln_id` and
`exposures`, a list of `exposure_id`, `environment`, `service` and
`artifact_sha256`.
