---
status: approved
issue: 583
author: olafkfreund
---

# Intent: Import CISA KEV and FIRST EPSS public feeds

## Problem

Fides records scanner findings per tenant, but it cannot tell which CVEs are
being exploited now (CISA KEV) or how likely exploitation is (FIRST EPSS).
Later Exposure stages need this data: matching (#585) and OSV (#584) build
on it. Today there is no place to store public vulnerability feeds, no way to
fetch them, and no way to load them on an air-gapped install.

Parent: #580 (Exposure roadmap, Stage 2). This issue covers only the feed
framework and the KEV and EPSS imports.

## Proposed outcome

- **O1.** With `FIDES_VULN_FEEDS` unset or `off`, the server starts no feed
  code and makes no feed request.
- **O2.** With `FIDES_VULN_FEEDS=import` and a directory holding the KEV JSON
  and the EPSS CSV, the server fills `kev_entries`, `epss_scores` and
  `vuln_feed_state`, and logs one line per feed with its revision and row
  count.
- **O3.** Re-importing the same revision writes nothing; a new revision
  replaces a feed's rows in one transaction; a second importer running at
  the same time gets `ErrBusy` and writes nothing.
- **O4.** With `FIDES_VULN_FEEDS=download`, the server fetches only the two
  fixed public HTTPS URLs through `internal/outbound`, sends no tenant data,
  and rejects bodies over the size caps.
- **O5.** The three feed tables are global (no `org_id`, no RLS) and readable
  by `fides_app`; a test pins their grants.
- **O6.** The EPSS import streams the file with bounded memory, and fails
  without writing when the file is empty, over its cap, or more than 1% of
  its rows are bad.
- **O7.** The three settings are documented in `docs/setup.md` and
  `web/setup.md` (with the air-gapped steps), the Fides skill configuration
  reference, and the Helm values (`off`).

## Affected users and systems

- `fides-server` (`cmd/server/main.go`): a new optional background loop.
- Postgres: one migration, three new global tables.
- Operators: three new env vars; air-gapped installs drop two files into a
  directory.
- CI: `./pkg/vulnfeed/` joins the integration test package list.
- No API, CLI, MCP or portal change. No change for tenants.

## Constraints

- No tenant data leaves the server: only whole public files are downloaded;
  no package names, purls or CVE lists are ever sent.
- Off by default. Nothing runs unless `FIDES_VULN_FEEDS` says so.
- No network in tests (fake transport, fixture directory).
- No new dependency (`lib/pq` is already in `go.mod`).
- Migrations idempotent; `schema.sql` and `0001_init.sql` untouched; the
  tables stay out of `schema-rls.sql`.
- Several replicas may run the loop at once.

## Open questions

None. The owner approved D1–D5 (Exposure roadmap, Stage 2); they are
recorded in the spec.
