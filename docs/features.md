# Fides Features & Real-World Examples

This guide covers the capabilities added across the platform, with copy-paste
examples for the CLI and API. All API calls use a bearer token
(`Authorization: Bearer $FIDES_API_TOKEN`) or a service-account key; the CLI
reads `FIDES_SERVER_URL` and `FIDES_API_TOKEN` from the environment.

> See also: [CLI reference](cli-reference.md) ·
> [ServiceNow](servicenow-integration.md) ·
> [AWS Secrets Manager](aws-secrets-manager.md) ·
> [Environment MCP compliance](environment-mcp-compliance.md)

---

## 1. Built-in evidence parsers (JUnit / Snyk / Trivy / SBOM)

Instead of hand-building JSON, point Fides at a raw report and it normalizes it
into a compliant/non-compliant attestation (attaching the original file).

```bash
# JUnit test results
fides attest junit  --trail $TRAIL --file ./reports/junit.xml --artifact-sha $DIGEST
# Snyk scan (compliant when no critical/high)
fides attest snyk   --trail $TRAIL --file ./reports/snyk.json
# Trivy image scan
fides attest trivy  --trail $TRAIL --file ./reports/trivy.json
```

The normalized payload (`{format, compliant, summary{counts}, findings}`) is
jq-evaluable, e.g. an attestation type with rule `.summary.failed == 0`.

For custom evidence, an administrator can attach a Draft 2020-12 JSON Schema
to the attestation type.

```bash
fides attestation-type create --name release-check --schema ./release-check.schema.json
```

Fides evaluates the schema and any jq rules when it records the attestation.
Schema failures make the attestation non-compliant and appear in the
attestation's validation errors. The submitted payload is recorded separately.
Use local references within the schema document and Go-compatible regular
expressions in `pattern` and `patternProperties`.

A type with neither a schema nor jq rules counts as compliant, unless an
administrator turns on the tenant setting `strict_attestation_schemas`.
Read `fides attestation-type schemaless` first; `docs/UPGRADING.md`
describes the switch.

`fides attest sbom` auto-detects CycloneDX vs SPDX JSON and additionally
persists a row per component (name, version, purl, licenses), linked to the
artifact — so you can search across every SBOM ever attested:

```bash
fides attest sbom --file ./sbom.json --artifact-sha $DIGEST   # --trail is optional

# Which artifacts contain a given component (e.g. auditing a CVE)?
fides search components --purl pkg:npm/lodash@4.17.20
fides search components --name log4j
```

## 2. Tamper-evident attestation chain

Every attestation is linked into a per-trail append-only hash chain. Any later
edit, deletion, or reorder is detectable.

```bash
fides verify-chain --trail $TRAIL          # exits non-zero (2) if the chain is broken
```

```bash
curl -H "Authorization: Bearer $FIDES_API_TOKEN" \
  $FIDES_SERVER_URL/api/v1/trails/$TRAIL/verify-chain
# {"valid":true,"count":4,"broken_at":-1}
```

## 3. Service accounts + rotatable API keys

Replace the single static token with per-tenant service accounts holding hashed,
rotatable keys.

```bash
fides service-account create --name ci-pipeline --role Writer
fides service-account issue-key --account $SA_ID --label "github-actions" --expires-hours 720
#  -> prints the full key ONCE: fides_<prefix>_<secret>
fides service-account list
# rotation: issue a new key, switch CI to it, then revoke the old one:
fides service-account revoke-key --account $SA_ID --key $OLD_KEY_ID
```

## 4. Per-environment artifact allow-lists / approvals

Explicitly approve a digest for an environment, and gate deploys on it.

```bash
fides allowlist add   --env $ENV --sha $DIGEST --reason "approved by release board"
fides allowlist check --env $ENV --sha $DIGEST    # exit 2 if not approved (use as a deploy gate)
fides allowlist list  --env $ENV
```

## 5. Environment policies + tags (conditional requirements)

Bind required attestation types to an environment, optionally only when a flow
tag matches (e.g. require a change record only for high-risk flows).

```bash
# tag a flow
curl -X POST $FIDES_SERVER_URL/api/v1/flows/$FLOW/tags \
  -H "Authorization: Bearer $FIDES_API_TOKEN" -d '{"tags":{"risk":"high"}}'

# policies on the environment
fides policy add --env $ENV --name tests     --require junit,trivy
fides policy add --env $ENV --name high-risk  --require servicenow-change --if-tag risk --if-value high

# gate a deploy: exits 2 if any applicable policy is unsatisfied
fides policy check --env $ENV --trail $TRAIL
```

## 6. Search & snapshot diff

```bash
fides search artifacts    --sha 3c8e7843 --name payments
fides search attestations --type junit --compliant false
fides env diff --env $ENV                  # diff the two most recent snapshots
fides env diff --env $ENV --from $SNAP_A --to $SNAP_B
```

## 7. Trail audit packages

Download a self-contained ZIP (trail, artifacts, attestations, chain verdict,
report) for auditors.

```bash
fides audit --trail $TRAIL --output trail-audit.zip
```

Use the signed format for offline review. [Verifying a Fides audit pack](verifying-a-fides-audit-pack.md)

## 8. Cloud runtimes and S3

```bash
fides snapshot ecs    --env $ENV --cluster my-ecs-cluster
fides snapshot lambda --env $ENV
fides snapshot cloud-run --env $ENV --service checkout --region europe-west2
fides snapshot azure-apps --env $ENV --resource-group production --app checkout
fides snapshot s3 --env $ENV --bucket release-artifacts --prefix checkout/
```

Create the Fides environment with type `cloud-run`, `azure-apps`, or `s3`.
The `fides_environment` Terraform resource accepts the same types and archives
the environment on destroy, retaining its snapshots.

- **Cloud Run** uses the active gcloud project unless you pass `--project`.
  The identity needs permission to read services and revisions. The collector
  records Cloud Run's resolved digest for each container in each traffic-serving
  revision, including revisions reachable through a traffic tag. [Cloud Run revision API](https://docs.cloud.google.com/run/docs/reference/rest/v1/namespaces.revisions)
- **Azure App Service and Functions** use the active Azure CLI subscription.
  For a running Linux container app, the collector records the digest pinned
  in the site's image configuration. For code apps, it reads the active Kudu
  ZIP on `WEBSITE_RUN_FROM_PACKAGE=1` or reads an immutable `versionid` ZIP
  configured at an Azure Blob HTTPS URL. Local packages require Kudu access
  through Microsoft Entra. A remote blob needs public or SAS read access.
  The collector rejects unsupported layouts and limits a package read to 1 GiB.
  [Run from a package](https://learn.microsoft.com/azure/app-service/deploy-run-package) ·
  [Kudu permissions](https://learn.microsoft.com/en-us/azure/app-service/resources-kudu)
- **S3** uses the AWS SDK's configured region and credentials. Grant
  `s3:ListBucket`, `s3:GetObject`, and `s3:GetObjectVersion` when objects are
  versioned. Encrypted buckets may also require KMS access. Object bytes
  stream into hashes for a manifest ordered by exact key.
  An empty prefix result has a stable digest. The collector lists the prefix
  again and rechecks object metadata, but mutable prefixes are not atomic.
  Each run incurs listing, metadata, download, and possible data-transfer
  charges.

Each of these collectors has a five-minute collection deadline and fails
the command on incomplete observation before sending a snapshot to Fides.

## 9. Logical environments

Aggregate physical environments into one compliance view.

```bash
fides logical-env create --name production --description "all prod runtimes"
fides logical-env add-member --id $LOGICAL --env $K8S_PROD_ENV
fides logical-env add-member --id $LOGICAL --env $ECS_PROD_ENV
fides logical-env state --id $LOGICAL       # unified running services across members
```

## 10. DORA delivery metrics

All four canonical DORA metrics: deployment frequency, change-failure rate,
**lead time for changes**, and **MTTR** (time-to-restore). Lead time is measured
from the git commit timestamp to the deployment anchor when the commit time is
recorded (true code-to-prod) — record it with `fides trail start --commit <sha>`
(auto-derived from git) or `--committed-at <RFC3339>`; otherwise it falls back to
the trail's creation time (pipeline lead time). MTTR is derived from
non-compliant → next-compliant deployments per service.

```bash
fides metrics --days 30
# {"deployments":42,"deployment_frequency_per_day":1.4,"change_failure_rate":0.03,
#  "lead_time_hours":6.2,"mttr_hours":1.5,"mttr_restored_count":3,...}

fides metrics deployment-frequency --weeks 12
# [{"environment":"prod","week":"2026-W27","deployments":7}, ...]  (weekly, per environment)
```

## 11. ServiceNow integration

Configure once, then CMDB sync + ITOM alerts + the ITSM change gate run on the
event engine. There is also a Go-served admin page at `/servicenow`
(view / verify / monitor). Full guide: [servicenow-integration.md](servicenow-integration.md).

```bash
fides servicenow config --instance-url https://acme.service-now.com \
  --auth-type basic --client-id svc-fides --secret-path fides/servicenow
fides servicenow change-check --trail $TRAIL --change CHG0030192
```

## 12. Slack notifications

```bash
# store the incoming-webhook URL as a secret (env var or Secrets Manager id), then:
fides slack config --secret-path fides/slack-webhook
```

Compliance events (`compliance.evaluated`, `snapshot.noncompliant`) are posted to
the channel when the event engine is enabled (`FIDES_EVENTS_ENABLED=true`).

### Outbound event delivery

With `FIDES_EVENTS_ENABLED=true`, attestation ingest commits its
`compliance.evaluated` event with the attestation. Snapshot ingest commits its
`snapshot.noncompliant` event for drift or shadows and its `snapshot.reported`
event for a nonempty service inventory with the snapshot. An enqueue failure
rolls back the corresponding ingest write. Events from artifact reports,
environment and flag changes, fetched attestations, segregation of duties,
and ServiceNow handlers retain their existing enqueue behavior.

Every attestation, whichever handler records it, every recorded approval and
every trail created with a commit also commits a `trail.changed` event with its
write (payload: the trail id and `cause`, `attestation`, `approval` or
`trail`; no identity). It drives the `fides/gate`
commit status and reaches catch-all webhooks and the SIEM forwarders like any
other event.

With exposure matching on, Slack also receives the three `exposure.*` events
and `cra.candidate.opened` (emitted from #593 on), and ServiceNow receives
`exposure.kev_listed` and `cra.candidate.opened`. See
[exposure notifications](exposure.md).

The dispatcher records and retries each configured sink independently until
it succeeds or reaches its attempt limit. When an event is first scheduled,
the registered sink names are fixed for that event. A dispatcher with no
registered sinks leaves unscheduled events queued. A lost acknowledgement can
cause duplicate delivery. The webhook sink can also retry individual targets
that already succeeded when another target failed in the same attempt.
Receivers can deduplicate per destination using the stable delivery or event
identifier.

### Exposure events

With `FIDES_EXPOSURE_MATCH_ENABLED=true` and the vulnerability feeds on, a job
matches each tenant's SBOM components against the local OSV data and, together
with scanner findings and VEX statements, tracks which vulnerable packages are
running: one episode per environment, service, vulnerability and package. It
queues an event only when an episode changes:

| Event | When |
|---|---|
| `exposure.opened` | A vulnerable package starts running |
| `exposure.kev_listed` | A running one is in the CISA KEV catalog (once per episode) |
| `exposure.closed` | It stops running, or is no longer found vulnerable |

The payload holds `exposure_id`, `environment_id`, `environment` (its name),
`tier` (`production`, `staging`, `dev` or empty), `service`, `vuln_id`,
`package`, `artifact_sha256`, `kev`, `at` (when the transition happened),
`opened_at` and, on close, `closed_at`. An episode is not closed while its service runs an artifact Fides
cannot judge (no digest, or neither an SBOM nor findings).

CRA [triage candidates](#triage-candidates) add two events. Both carry
`candidate_id`, `vuln_id` and `exposures` (the entries added by that run, each
with `exposure_id`, `environment`, `service` and `artifact_sha256`):

| Event | When |
|---|---|
| `cra.candidate.opened` | A new candidate is recorded |
| `cra.candidate.new_exposure` | A dismissed or confirmed candidate gains an exposure |

Each transition is also written to the
[exposure ledger](verifying-a-fides-audit-pack.md#proof-of-exposure), a signed-pack
exportable trail (`GET /api/v1/exposure/ledger`).

The [Exposure](exposure.md) API, CLI and MCP tools read what runs where. An
admin can accept a vulnerability until a date, or import `.snyk` ignores;
accepted findings stay listed and are marked `accepted`.

## 13. Other integration config (CLI)

```bash
fides git-provider config --provider github --host github.com \
  --api-base https://api.github.com --token-path fides/gh-token --inbound-secret-path fides/gh-webhook
fides webhook config --name audit-sink --url https://example.com/hook --secret-path fides/hook-secret
fides user set-password --user $USER_ID --password 'S0me-Strong-Pass'
```

## 14. Flows, trails & artifacts from the CLI

```bash
fides flow list                    # all flows
fides flow trails --flow $FLOW     # the flow's build trails (name, commit, compliance)
fides flow artifacts --flow $FLOW  # artifacts across the flow's trails (with fingerprints)
```

## 15. Policies: create, delete & AI-drafted rules

```bash
# draft rules from plain English via the configured LLM
fides policy generate --framework SOC2 \
  --description "block critical CVEs and require passing unit tests plus an SBOM"

# create / delete a named policy
fides policy create --name production-release-rules --rules-file rules.json
fides policy delete --id $POLICY_ID
```

The same wizard (with AI drafting) is available in the portal at **Policies → New Policy**.
The portal edits rules in a **Monaco code editor** (JSON syntax highlighting,
bracket matching, line numbers) with two actions:

- **Format** — pretty-prints the rules JSON in place.
- **Check & fix** — sends the rules to `POST /api/v1/ai/lint-policy`, which reviews
  them for JSON errors and jq best practices and rewrites them (via the configured
  LLM; falls back to a deterministic validate-and-format when no LLM is set),
  showing review notes below the editor.

The editor is resizable (drag the bottom edge) and has an **Expand** toggle for a
near-fullscreen view.

## 16. AI tools — the Fides MCP server (`fides-mcp`)

Fides ships a Model Context Protocol server so **Claude Code**, Cursor, and Claude
Desktop can query your compliance data **and read the docs** in-conversation.

```jsonc
// .mcp.json
{ "mcpServers": { "fides": {
  "command": "/path/to/fides-mcp",
  "args": ["--read-only"],
  "env": { "FIDES_SERVER_URL": "https://fides.example.com", "FIDES_API_TOKEN": "<read-only service-account key>" }
} } }
```

Tools include `list_flows`/`list_environments`/`list_policies`, `check_compliance`,
`search_artifacts`, `search_attestations`, `get_controls_coverage`,
`get_deployment_frequency`, the ServiceNow tools, and provenance recording. It also
exposes the documentation as MCP **resources** (`fides://docs/*`). Full guide:
[mcp-server.md](mcp-server.md).

**In-browser WebMCP** — the portal also registers Fides tools with the browser's
WebMCP surface (the W3C `document.modelContext` API, with the `@mcp-b/global`
polyfill as a fallback), so a browser-integrated agent or a **local LLM/assistant**
can drive Fides directly from the page using your session. Exposed tools:
`fides_list_flows`, `fides_list_environments`, `fides_list_policies`,
`fides_controls_coverage`, `fides_search_artifacts`, `fides_search_attestations`,
`fides_deployment_frequency`, `fides_compliance_summary` (read-only), plus the
safe actions `fides_enforce_control` and `fides_import_framework`. Native WebMCP
needs Chrome with the origin trial; elsewhere the polyfill bridge is used, and it
no-ops if the browser has neither.

## 17. Regulated compliance & governance

Adopt a control framework, gather evidence for it, and turn the result into a change decision that flows into ServiceNow.

```bash
# adopt a framework's control catalog (idempotent); one of
#   SOC2 | ISO27001 | NIST-800-53 | PCI-DSS | DORA | PSD2 | SOX
fides control import --framework SOC2
fides control frameworks          # list catalogs
fides control coverage            # evidence + environment coverage per control

# enforce control(s) — creates an enabled environment policy requiring the
# control's evidence types, so coverage reflects it. Idempotent.
fides control enforce --key SOC2-CC7.1 --env <env-id>
fides control enforce --all-controls --all-environments   # raise coverage everywhere

# auditor-ready, control-by-control report for a framework
fides report --framework SOC2

# evidence-backed approve/hold verdict + 0-100 risk score (exits 2 on HOLD)
fides change-gate --trail <trail-id>

# record a segregation-of-duties approval (human vs machine; four-eyes = 2 humans)
fides approve --trail <trail-id> --reason "reviewed by platform lead"

# record the deploying identity's approval too, so the change gate can prove
# committer != approver != deployer
fides approve --trail <trail-id> --role deployer --reason "prod deploy"
```

- **Segregation-of-duties attestation**: every `fides change-gate` and `fides
  approve` call (re-)records a `segregation-of-duties` attestation on the trail,
  proving the committer (from the trail's `--committer` commit-metadata tag),
  the approver(s), and the deployer are distinct identities — `compliant: true`
  only when all three roles are pairwise-distinct. Required by PCI-DSS 4.0 and
  SOX ITGC change-management controls; the payload is shaped for ServiceNow to
  read directly. **See the [Segregation of duties guide](segregation-of-duties.md)**
  for how each identity is supplied (CLI + API) with a worked `compliant: true`
  example — note identities register under `/api/v1/tenant/users`, not `/api/v1/users`.

- **Change gate → ServiceNow**: `POST /api/v1/servicenow/change-gate {trail_id, change_number}`
  writes the verdict + risk onto the matching Change Request (work note + `risk`
  field). Fides advises; ServiceNow decides.
- **Segregation of duties**: the gate will not recommend approval without at least
  one human approval; a missing sign-off raises the risk score.
- **On-behalf-of approval delegation**: `POST /api/v1/trails/{id}/approvals` accepts
  an optional `on_behalf_of` (human email) so a shared service token — e.g. the SARC
  portal — can record a real human approval that counts toward four-eyes (unless
  `FIDES_REQUIRE_HUMAN_APPROVAL=true`, which never counts a delegated approval). Default-deny:
  honored only when `FIDES_DELEGATED_APPROVAL_ENABLED=true`, the caller is an Admin
  service token, and `on_behalf_of` is a valid email matching a known org user. When
  honored the approval is recorded with `approver_kind=session` and the delegating
  service principal is captured in `delegated_by` (and the audit log); otherwise
  `on_behalf_of` is ignored and the approval is attributed to the token. See
  `FIDES_DELEGATED_APPROVAL_ENABLED` in the configuration reference.
- **Portal**: the **Controls** page opens on an at-a-glance summary (control count,
  average coverage, fully-covered vs gaps) with coverage **grouped by framework**
  (least-covered first). **Click a control** to drill into its required evidence
  types and **per-environment enforcement** — enforce it in one environment or
  everywhere with a button; the backing environment policy is created and coverage
  updates immediately. Adopting a framework and adding custom controls live in a
  collapsible "Add or import controls" section. The **Dashboard** top stat cards are
  clickable and deep-link to their source (e.g. *Active Alerts* → non-compliant
  attestations, *Tracked Artifacts* → the artifacts list).

## 18. Tenant isolation, WORM retention & git providers

- **Row-Level Security**: enable database-enforced tenant isolation with
  `FIDES_RLS_ENABLED=true`. The app connects as a least-privilege `fides_app`
  role; `schema-rls.sql` policies isolate every tenant table. See
  [Setup & Seeding](setup.md).
- **WORM evidence retention**: set `FIDES_OBJECT_LOCK_MODE=GOVERNANCE|COMPLIANCE`
  and `FIDES_EVIDENCE_RETENTION_DAYS=<n>` to write evidence with an S3 Object Lock
  retain-until date (the bucket must have Object Lock enabled) — for DORA/SOX.
- **Git providers**: commit-status checks and signed inbound push webhooks for
  **GitHub, GitLab, Bitbucket, and Azure DevOps**
  (`fides git-provider config --provider <github|gitlab|bitbucket|azure-devops> ...`).
  Two statuses are posted on a trail's commit: `fides/compliance` (the result
  of the latest attestation event, kept for existing branch protection rules)
  and `fides/gate`, the change-gate verdict of the commit. `fides/gate` passes
  only when the newest trail of every flow that recorded the same repository
  and commit passes the change gate (controls, evidence, waivers, a human
  approval). Require `fides/gate` in branch protection;
  `FIDES_GITSTATUS_GATE=false` turns it off. Connect a repository to one
  Fides tenant only: each tenant posts its own verdict and the last post wins.
- **Git attestation downloads** use the configured GitHub or GitLab API origin
  for authenticated requests, including redirects. The scheme, hostname, and
  effective port must match, and the configured API may be private. Signed
  downloads on a different origin require public HTTPS and use a separate client
  without provider credentials or cookies. Their redirects stay on the download
  origin. [Authorization inventory (#523)](https://github.com/olafkfreund/fides/issues/523).

## 19. Install & seed

Use the Helm chart (server + a one-step seed job) or the seed script:

```bash
helm install fides ./charts/fides -n fides --create-namespace \
  --set database.host=<pg-host> --set database.ownerPassword=<pw> \
  --set database.appPassword=<pw> --set org.id=$(uuidgen) \
  --set portal.username=admin --set portal.password=<pw>
# or, against an existing Postgres:
ORG_NAME="Acme Corp" ./scripts/setup-db.sh
```

Full walkthrough (RLS role, secrets, first login, upgrade path): [Setup & Seeding](setup.md).

## 20. Cosign / Sigstore image signature verification

Gate a deploy on a container image's cosign signature — keyless (OIDC
identity anchored via Fulcio + Rekor) or key-based — and record the verdict
as a `cosign-verification` attestation on the trail.

```bash
# Keyless: verify a GitHub Actions-signed image and record the verdict
fides verify-image --sha256 $DIGEST \
  --signer "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main" \
  --issuer "https://token.actions.githubusercontent.com" \
  --bundle ./cosign-bundle.json --trail $TRAIL

# Key-based
fides verify-image --sha256 $DIGEST --key ./cosign.pub --bundle ./cosign-bundle.json
```

Exits non-zero (2) if the signature does not verify, so it can be used as a
deploy gate the same way as `change-gate`/`verify-chain`/`policy check`. The
`--bundle` flag points at a Sigstore verification bundle (JSON), e.g. from
`cosign verify --bundle out.json` or `cosign download signature`; automatic
registry lookup from a bare `--sha256` digest alone is tracked as follow-up
work (see the TODO in `pkg/cosignverify`).

## 21. Vulnerability impact index & VEX

Turn point-in-time scan evidence into a live "which running environments ship
CVE-X?" query. CVE IDs are extracted from ingested trivy/snyk/sarif attestations
into a queryable index, joined through SBOM components and runtime snapshots to
the environments actually running each affected artifact.

VEX statements suppress a CVE so teams focus on *exploitable* exposure. A
statement is org-wide or scoped to an artifact (`--product`), and can name one
component (`--subcomponent`, a purl). By default any `not_affected` statement
suppresses. With `FIDES_VEX_V2_ENABLED=true` the latest, most specific
statement decides, `fixed` suppresses too and aliases apply; while it is off,
the reports preview the difference in `vex_v2_preview`.

```bash
# Which artifacts + running environments are affected by a CVE?
fides impact --cve CVE-2021-44228

# Mark a CVE not-exploitable in one component, wherever it is used.
fides vex --cve CVE-2021-44228 --status not_affected \
  --subcomponent "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" \
  --justification "vulnerable lookup disabled"

# Import a vendor's OpenVEX document (admin).
fides vex import --file vex.json

# Index scans recorded before CVE extraction shipped (idempotent, admin):
fides impact --backfill
```

## 22. AI-authored-code provenance (`code.authorship`)

Record whether a change was authored by a human or an AI agent, parsed from the
commit's git trailers (`Co-Authored-By:`, `*-Session:`, `Reviewed-by:`).
AI-authored changes without a human reviewer are recorded non-compliant, so a
control requiring `code.authorship` holds the change gate until an
agent-generated change has been reviewed.

```bash
fides attest authorship --trail $TRAIL --commit HEAD --reviewer "olaf@acme.com"
# then require it: fides control add --key AI-CODE-REVIEW --require code.authorship
```

## 23. EU Cyber Resilience Act (CRA) framework

`CRA` is a built-in framework catalog mapping the Annex I essential requirements
(vulnerability handling, machine-readable SBOM, secure development, artifact
integrity, change management) to Fides evidence types. Adopt it and report on it
like any other framework — including OSCAL export.

```bash
fides control import --framework CRA
fides report --framework CRA               # add --format oscal for a machine-readable report

# CRA Art. 14 — the 24-hour exploited-vulnerability / incident reporting set:
# exploitable vulnerabilities (VEX-suppressed excluded) found in the window,
# with their affected artifacts and the environments running them.
fides report --cra-incidents --hours 24
```

### Reporting cases and deadlines

Start a case when the operator establishes awareness of an actively exploited
vulnerability or severe incident. The 24-hour early warning and 72-hour
notification deadlines use that awareness timestamp. The final deadline uses
the case type and the timestamp of its trigger.

| Case type | Final report deadline |
|-----------|-----------------------|
| Actively exploited vulnerability | 14 days after a corrective or mitigating measure becomes available |
| Severe incident | One calendar month after the incident notification is submitted |

A final deadline stays pending until its trigger is known. Track intermediate
reports requested by the coordinating CSIRT as separate filings. Keep evidence
of earlier filings when relying on information already provided. Check the
reporting obligations and platform workflow for your case.
[Article 14 of the Cyber Resilience Act](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX%3A32024R2847)
· [ENISA filing guidance](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/cra-srp-guidance-ar-notification-submission-and-update)

Create a case with `fides cra create --file case.json`. Supply `kind`
(`vulnerability` or `severe-incident`), `title`, and an RFC 3339
`awareness_at`. A vulnerability case also accepts `cve` and
`measure_available_at`. Link tenant trails or artifacts through `links`.
Use `fides cra correct --case "$CASE_ID" --file update.json` to add links or a
milestone. A case Admin supplies a `correction_reason` when changing an
established timestamp.

Prepare a draft with `fides cra export --case "$CASE_ID" --file stage.json`.
Supply `stage` (`early-warning`, `notification`, `final`, or a requested
`intermediate`) and optional `fields`. The response includes the worksheet
payload, its ID, and its SHA-256 digest. Use the worksheet to complete the
required fields and file in the Single Reporting Platform.

After actual filing, run `fides cra submit --case "$CASE_ID" --file filing.json`.
Supply `export_id`, `worksheet_sha256` from the worksheet response,
`payload_sha256` of the exact filed report saved by the operator,
`submitted_at`, and `external_reference`. With a service credential, include
the operator's name or email in `operator`. Fides records the declared
operator alongside the credential type. A confirmed filing adds evidence to
the trails linked at confirmation time.

With `FIDES_EVENTS_ENABLED=true`, the outbox queues due-soon reminders one
hour before a deadline and overdue reminders once the deadline passes.
Configured Slack and ServiceNow destinations receive the case ID, stage, and
deadline. Corrections retain prior deadlines and reminder history.

### Triage candidates

With `FIDES_CRA_CANDIDATES_ENABLED=true` (default off, needs exposure matching),
each matching run records a candidate for every CISA KEV vulnerability that is
open in an environment with tier `production`: one candidate per tenant and CVE,
listing the affected environments, services and artifact digests. Environments
with no tier never produce one.

A candidate is not a case: under Article 14 the 24-hour clock runs from your
awareness, and a feed match is not awareness. Confirm a candidate with the time
you actually became aware, which may be earlier than the detection. See
[Article 14 of the Cyber Resilience Act](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX%3A32024R2847).

- `fides cra candidates [--status open|dismissed|confirmed]` lists them.
- `fides cra candidates confirm --id <id> --awareness <RFC3339> --title <title>`
  (Admin) opens a vulnerability case and links the affected artifacts. Digests
  that no longer belong to a trail are returned as `unlinked_artifacts`.
- `fides cra candidates dismiss --id <id> --reason <text>` (Admin) records why
  it is not reportable. A dismissed candidate is never re-opened; to report it
  later, use `fides cra create`.

A candidate stays as it is when the exposure closes. A confirmed case does not
gain links for artifacts that appear later.

## 24. External RFC3161 timestamp anchoring

The tamper-evidence chain is an internal hash chain. Anchor a trail's chain head
to an external RFC3161 Time-Stamp Authority so an auditor can prove the head
existed at a point in time — independently of the Fides database.

```bash
fides anchor --trail $TRAIL --tsa https://freetsa.org/tsr
fides verify-chain --trail $TRAIL          # response now includes external_anchor{anchored,timestamp,head_matches}
```

The server rejects TSA URLs that resolve to private/loopback/metadata addresses,
and a timestamp token is trusted only if it carries a verifiable signature. Set
`FIDES_TSA_ROOTS` to a PEM bundle of trusted TSA CA certificates to additionally
require that the token's certificate chains to one of them (root pinning);
without it, only the token's own signature is checked.

## 25. SIEM streaming (Splunk HEC / OTLP)

Stream every governance event (change / approval / gate / compliance) to a SIEM
via the Splunk HTTP Event Collector, building the chain of evidence auditors
expect. Opt in on the server:

```bash
FIDES_EVENTS_ENABLED=true \
FIDES_SIEM_HEC_URL=https://splunk.example.com:8088/services/collector/event \
FIDES_SIEM_HEC_TOKEN=<hec-token> \
  fides-server
```

Or ship the same events as OpenTelemetry logs to any OTLP/HTTP collector, with
`FIDES_SIEM_OTLP_ENDPOINT` and an optional `FIDES_SIEM_OTLP_TOKEN`.

Or forward the same events as OpenTelemetry logs (OTLP/HTTP) to a collector — a
vendor-neutral alternative that works with any OTLP-compatible SIEM:

```bash
FIDES_EVENTS_ENABLED=true \
FIDES_SIEM_OTLP_ENDPOINT=http://otel-collector:4318/v1/logs \
FIDES_SIEM_OTLP_TOKEN=<optional-bearer> \
  fides-server
```

## 26. Persistent sessions (horizontal scale)

Portal sessions are in-memory by default. For multi-replica / HA deployments,
enable the Postgres-backed session store so sessions survive restarts and are
shared across replicas (only a hash of each token is stored):

```bash
FIDES_DB_SESSIONS=true fides-server   # requires migration 0020 (applied on boot)
```

Expired session rows are purged automatically by a background sweep (hourly) in
addition to being evicted lazily on lookup.

## 27. Feature-flag change governance

Fides is the **system-of-record for feature-flag *changes*** — not a flag
evaluation engine (keep that in Unleash/Flagsmith/OpenFeature). A flag change is
recorded as a `flag.changed` attestation on a per-change trail, chained into the
tamper-evidence ledger and emitted as a `flag.changed` event — so flag flips are
auditable and can be governed exactly like deployments.

```bash
fides flag record --flag-key checkout-v2 --env prod --from off --to on \
  --actor olaf@acme.com --source unleash
```

Because it's a normal attestation on a trail, the rest of the platform applies:
require it as a control so a deploy is held until flag changes are evidenced
(`fides control add --key FLAG-GOVERNANCE --require flag.changed`), demand
four-eyes sign-off for high-risk flips via the segregation-of-duties flow, and
export the history in the trail audit package. Flag tools feed this endpoint via
their outbound webhooks (`--source unleash|flagsmith`).

**Policy on flag changes (JQ).** Register JQ rules on the `flag.changed`
attestation type and a flag change that violates them is recorded
**non-compliant** — failing the change gate on its trail. Example templates
(the payload is `{flag_key, environment, old_state, new_state, actor, source,
targeting}`):

```jsonc
// every flag change must name who made it (accountability)
".actor != \"\""

// production flips must name an actor; non-prod is unrestricted
".environment != \"prod\" or .actor != \"\""

// a rollout targeting > 50% of users must be approved out-of-band
"(.targeting.percentage // 0) <= 50 or (.actor != \"\")"
```

Register them via `POST /api/v1/attestation-types`
(`{"name":"flag.changed","jq_rules":[".actor != \"\""]}`); with no rules
registered, flag changes are compliant by default.

**Four-eyes on high-risk flips (segregation of duties).** The `--actor` is
recorded as the flag-change trail's committer, so the existing SoD evaluation
applies: **you cannot approve your own flip** — an approval by the actor is a
committer-is-also-approver collision (non-compliant). Require it and gate on it:

```bash
# hold high-risk flag changes until a distinct reviewer (and releaser) sign off
fides control add --key FLAG-FOUR-EYES --require segregation-of-duties

# a DIFFERENT person signs off on olaf's flip (self-approval is rejected)
fides approve --trail $FLAG_TRAIL --role approver   --reason "reviewed"    # by someone != actor
fides approve --trail $FLAG_TRAIL --role deployer   --reason "released"    # a third identity
fides change-gate --trail $FLAG_TRAIL               # green only when committer != approver != deployer
```

**Feeding it from your flag tool.** Point the provider's outbound webhook at
`POST /api/v1/flags/webhook/{provider}` (`unleash` or `flagsmith`) and configure
it to send a Fides service-account key as the `Authorization` header — Fides
normalizes the payload and records the `flag.changed` attestation:

```text
Unleash:   Addon → Webhook → URL https://fides.example.com/api/v1/flags/webhook/unleash
Flagsmith: Integrations → Webhooks → URL …/api/v1/flags/webhook/flagsmith
           (Authorization: Bearer fides_<service-account-key>)
```

**OpenFeature (SDK-side, optional).** For sampled runtime evidence, an
OpenFeature *finally* hook can post evaluations for critical flags — the spec's
designated seam for "publishing records in other services":

```js
import { OpenFeature, Hook } from "@openfeature/server-sdk";

const fidesHook /* : Hook */ = {
  finally: (ctx, details) => {
    if (!CRITICAL_FLAGS.has(ctx.flagKey)) return;         // sample: critical flags only
    fetch(`${FIDES}/api/v1/flags/changed`, {               // the direct recording endpoint
      method: "POST",
      headers: { Authorization: `Bearer ${FIDES_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ flag_key: ctx.flagKey, new_state: String(details.value), source: "openfeature" }),
    }).catch(() => {});                                    // never block evaluation
  },
};
OpenFeature.addHooks(fidesHook);
```

**Audit & history.** Every flag change is its own trail, so
`fides audit --trail <flag-trail>` exports it (flag.changed attestation + chain
verdict) in the auditor ZIP. List recent changes with `fides flag list` /
`GET /api/v1/flags/history`, or browse them in the **Feature Flags** tab of the
Go-served `/admin` console (flag, environment, state change, actor, compliance).

## 28. Kubernetes admission webhook

A `ValidatingAdmissionWebhook` at `/api/v1/admission/validate/<token>` checks
every container image of a new Pod in the namespaces you opt in
(`fides-admission=enforce` label). Each image can fail one of four checks:

| Check | Fails when |
| ----- | ---------- |
| `shadow` | the digest is not registered in Fides |
| `noncompliant` | the image's trail has a failing attestation |
| `no_evidence` | the image is registered but its trail has no attestations, or it has no trail |
| `unpinned` | the reference is not `<name>@sha256:<64 hex>` |

Server settings:

- `FIDES_ADMISSION_ORG_ID`: the tenant the webhook checks against.
- `FIDES_ADMISSION_TOKEN`: the path token (at least 32 characters).
- `FIDES_ADMISSION_MODE`: `audit` (default) never denies; `enforce` denies.
- `FIDES_ADMISSION_STRICT`: what `no_evidence` and `unpinned` do.

| `FIDES_ADMISSION_MODE` | `FIDES_ADMISSION_STRICT` | shadow, noncompliant | no_evidence, unpinned |
| ---------------------- | ------------------------ | -------------------- | --------------------- |
| enforce | enforce | deny | deny |
| enforce | audit (default, also unset or unknown) | deny | would-deny |
| audit | audit or enforce | would-deny | would-deny |
| any | off | as before | not checked |

Token rotation, cutover and the reference manifest: [Upgrading](UPGRADING.md#admission-webhook) and `kubernetes/admission-webhook.example.yaml`.

### Counting would-be denials

A would-deny is a check that failed without denying the Pod. Each one
returns a warning to the client, writes one log line

```text
admission: would-deny check=no_evidence namespace="team-a" image="registry.example/app@sha256:…"
```

and increments `fides_admission_would_deny_total{check="<check>"}` on
`/metrics`. The counter has no namespace label; count per namespace from
the logs. With `kubectl` (the selector is `app=fides-server` for
`kubernetes/fides-deploy.yaml`, `app.kubernetes.io/name=<chart name>` for
the Helm chart):

```bash
set -o pipefail
kubectl -n fides get pods -l app=fides-server -o name | grep -q . \
  || { echo "selector matches no Fides server" >&2; exit 1; }
kubectl -n fides logs -l app=fides-server --since=24h --tail=-1 --max-log-requests=20 \
  | grep -o 'admission: would-deny check=[a-z_]* namespace="[^"]*"' \
  | sort | uniq -c | sort -rn
```

With CloudWatch Logs Insights on the server's log group:

```text
fields @message
| filter @message like /admission: would-deny/
| parse @message 'check=* namespace="*"' as check, namespace
| stats count(*) by namespace, check
```

No output means "no would-denies" only when the selector check passed,
`kubectl logs` succeeded (under `pipefail` a `grep` with no match exits 1,
so check for a `kubectl` error) and `FIDES_ADMISSION_STRICT` was `audit`.
To prove the pipeline end to end, send a probe that creates nothing:
`kubectl -n <gated namespace> run fides-probe --image=busybox:latest --restart=Never --dry-run=server`,
then look for its `check=unpinned` line.

### Rollout

1. Run with `FIDES_ADMISSION_STRICT` unset (`audit`).
2. Count would-denies per namespace; pin images by digest and record
   evidence for the ones that show up.
3. Set `FIDES_ADMISSION_STRICT=enforce` once the gated namespaces show
   none. To roll back, set it to `audit` or `off`.

## Fides' own supply chain

Fides asks you to produce evidence. It produces the same evidence for itself, on
every release, and you can check it without taking our word for anything.

| What | How to verify |
|:--|:--|
| **Signature** — every image is cosign-signed keyless via GitHub OIDC | `cosign verify --certificate-identity https://github.com/olafkfreund/fides/.github/workflows/publish-ghcr.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com ghcr.io/olafkfreund/fides-server:<tag>` |
| **SBOM** — CycloneDX, generated from the pushed digest | `cosign download attestation --predicate-type cyclonedx ghcr.io/olafkfreund/fides-server:<tag>` |
| **Vulnerabilities** — Trivy gate on fixable HIGH/CRITICAL, blocking, no exceptions | the build fails rather than publishing |
| **Provenance** — the build records itself into a Fides instance | trail named `<commit-sha>-fides-server` |
| **Reproducible** — `-trimpath` on every binary, so no builder paths are embedded | `strings <binary> \| grep /home` returns nothing |

The SBOM is generated **from the pushed image digest**, not from the source
tree. Scanning the working directory would list thousands of components that
never ship — `node_modules`, CI fixtures, test data — and describe something
other than what runs.

That SBOM is then recorded back into Fides through `fides attest sbom`, which is
the same command this documentation asks you to run. It satisfies SOC2-CC7.2,
NIST-SR-4 and DORA-THIRD-PARTY for our own artifacts, on the same rails as
yours.
