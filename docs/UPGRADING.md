# Upgrading Fides

Behaviour changes that alter what Fides *does* rather than what it offers — the
kind that look like a regression if you meet them without warning. New features
are not listed here; the release notes cover those.

Fides is `v0.x`. Anything may change, and this document is where the changes
that can bite an existing deployment get written down.

## Revoke vulnerability acceptances before downgrading

Migration 0049 lets an exception accept a vulnerability (`vuln_id`). Older
versions ignore that column and read such a row as a waiver for the control
keyed `vulnerability`. Before you downgrade, revoke them
(`UPDATE control_exceptions SET revoked = true WHERE vuln_id <> ''`). During a
rolling upgrade, old pods read them the same way; this matters only if you have
a control with that key.

## Exposure events now reach Slack and ServiceNow

With `FIDES_EXPOSURE_MATCH_ENABLED=true` and `FIDES_EVENTS_ENABLED=true`, a
tenant's configured Slack channel receives the exposure events, and ServiceNow
receives `exposure.kev_listed`. See [exposure notifications](exposure.md).

- **The first run reaches them too.** Slack gets one message for each current
  exposure and rate-limits incoming webhooks. A delivery that fails 8 times is
  dead-lettered.
- **ServiceNow alerts are not closed automatically.** `exposure.closed` is not
  sent to ServiceNow.

## CRA triage candidates (off by default)

`FIDES_CRA_CANDIDATES_ENABLED=true` makes the exposure matching job record a
candidate for each CISA KEV vulnerability open in production. Nothing changes
until you set it, and no CRA case or deadline is created without an Admin
confirming.

- **It needs exposure matching.** Without `FIDES_EXPOSURE_MATCH_ENABLED=true`
  and the feeds on, the server logs a warning and records nothing.
- **Set environment tiers first.** Only tier `production` counts; an
  environment with no tier never produces a candidate.
- **The first run is a burst.** It records a candidate, and queues one
  `cra.candidate.opened`, for every current KEV exposure in production.
- **Slack and unfiltered webhooks receive the events**
  (`cra.candidate.opened`, `cra.candidate.new_exposure`).

## The exposure ledger trail

With exposure matching on, every transition is also recorded on a new
server-owned flow, `fides-exposure`. See
[Proof of exposure](verifying-a-fides-audit-pack.md#proof-of-exposure).

- **The flow is read-only for clients.** Posting an attestation to one of its
  trails, or creating a trail in it, returns `403`, whether matching is on or
  off.
- **An existing flow of that name is adopted** and becomes read-only too. Check
  before you upgrade, and rename it if it is yours:

  ```sql
  SELECT org_id, id FROM flows WHERE name = 'fides-exposure';
  ```

- **A ledger write failure stops that tenant's matching run**, so no state is
  kept without its record.

## Exposure matching (off by default)

`FIDES_EXPOSURE_MATCH_ENABLED=true`, with the vulnerability feeds on, starts a
job that matches SBOM components and tracks running exposure. Nothing changes
until you set it.

- **The first run is a burst.** It queues one `exposure.opened` for every
  current exposure. Webhooks with no event filter and SIEM forwarders receive
  them all.
- **Some episodes stay open on purpose.** While a service runs an artifact with
  no digest, or with neither an SBOM nor findings, its episodes are not
  reported closed. Upload the SBOM to let them close.
- **Turning it off freezes the state.** Open episodes and `osv` findings stay
  as they were; no `exposure.closed` is sent.

## Approvals are append-only and can require a human

- **Always on: approvals are an append-only, hash-chained log.** A repeated
  approval is a new entry, and `GET /api/v1/trails/{id}/approvals` now lists every
  entry with its `action` and the trail's `artifact_digests` at that moment. The
  database refuses `UPDATE` and `DELETE` on `trail_approvals`; deleting a trail or
  tenant still cascades. Per-request portal Basic Auth approvals are stored as
  `approver_kind=basic`, and service-account keys approve as
  `service-account:<account id>` instead of the shared `service-account`.
- **Drain the old version before this one starts.** Do not let old and new
  pods overlap (the default rolling update does). The old change gate counts
  every approval row, so once a new pod has recorded a re-approval or a
  withdrawal, an old pod can report two human approvers, or count a withdrawn
  sign-off, and approve the gate. `kubernetes/fides-deploy.yaml` now sets
  `strategy: Recreate` on `fides-server`, so the CI deploy stops the old pod
  before starting the new one (a short outage on every deploy). Other
  installs (the Helm chart, your own manifests) must do the same: use
  `Recreate`, or scale to zero first
  (`kubectl -n fides scale deployment/fides-server --replicas=0`).
- **Rollback is not a plain revert.** Run
  `pkg/db/rollback/0039_trail_approval_chain.down.sql` as the table owner first,
  then deploy the reverted code. It discards approval history, so export the
  trails' audit packs before.
- **New: withdrawal.** `"action": "revoke"`, `fides approve --revoke`, or
  **Withdraw** on the portal's Flows page. A withdrawn approver or deployer
  re-opens the segregation-of-duties control.
- **`FIDES_REQUIRE_HUMAN_APPROVAL=true`** (default off) counts only an approver
  sign-off from a logged-in Fides session that covers every artifact on the
  trail. CLI and API-key approvals, delegated (`on_behalf_of`) approvals
  (including ones recorded before the flip), Basic Auth, deployers and approvals
  from before this release never count. Re-approve in-flight trails after
  turning it on.
- **SARC:** users sign in to Fides and press **Approve** on the trail in Flows.
  Turn the switch on only after that works. A later release makes it the
  default.
- **`fides verify-pack` checks the approval chain**, and lists pre-upgrade
  approvals as not hash-verified (the pack still verifies).

## VEX statements: subcomponent, and a new rule behind a switch

- **Purl products moved.** A migration moves component purls from `product`
  into the new `subcomponent` field. `POST /api/v1/vex` still accepts a purl
  as `product`, stores it as `subcomponent` and returns a warning; a purl
  `product` together with a `subcomponent` is rejected.
- **The new rule is off by default.** `FIDES_VEX_V2_ENABLED=true` turns it
  on. While it is off, `impact` and the CRA report answer as before and add
  `vex_v2_preview: {would_hide, would_show}` (artifacts in `impact`, CVE ids
  in the CRA report). Read those counts before turning it on.
- **With the switch on, one statement decides per finding.** Artifact scope
  beats org-wide, component scope beats whole artifact, then the newest
  statement wins. So a later `affected` overrides an earlier `not_affected`.
  `fixed` suppresses too, and a statement on an alias (for example the CVE of
  a `GHSA-` finding) applies. A statement on one package no longer hides an
  image where another package carries the same CVE. Findings may reappear or
  disappear.
- **OpenVEX import** (`fides vex import --file vex.json`) skips products
  without a `@sha256:` digest, with a warning. It never widens them to the
  whole organisation.
- **Rolling the binary back.** Old code reads an empty `product` as org-wide,
  and this also applies while old pods run during the rollout. Unsetting the
  switch needs no SQL. Before running an old binary again, run this as a
  database owner that bypasses row-level security:

  ```sql
  BEGIN;
  UPDATE vex_statements SET status = 'under_investigation'
    WHERE product <> '' AND subcomponent <> '';  -- old code cannot express these
  UPDATE vex_statements SET product = subcomponent, subcomponent = ''
    WHERE product = '' AND subcomponent <> '';
  COMMIT;
  ```

## OSV advisory import

- **Nothing changes until `FIDES_VULN_FEED_ECOSYSTEMS` is set.** The migration
  adds two empty global tables, `osv_advisories` and `osv_affected`.
- Setting it (with `FIDES_VULN_FEEDS=download`) adds egress to
  `osv-vulnerabilities.storage.googleapis.com`, temporary disk for each zip and
  database growth. See [setup](setup.md#vulnerability-feeds-optional).

## Gate verdict commit status

- **A second commit status, `fides/gate`.** With a git provider configured and
  `FIDES_EVENTS_ENABLED=true`, Fides now also posts `fides/gate` on each
  trail's commit. It is the change-gate verdict of the commit: it passes only
  when the newest trail of every flow that recorded the same repository and
  commit passes the change gate (every active control met by compliant
  evidence or waived, and a human approval). Otherwise it fails, and its
  description names the failed controls, the controls missing evidence and
  the trails without a human approval.
- **`fides/compliance` is unchanged, and will be retired.** It still reports
  the result of the latest attestation event, which is not the trail's
  verdict: a passing attestation after a failing one turns it green. A later
  release retires it. Move branch protection and merge rules to require
  `fides/gate` once one of your commits shows it.
- **Every flow on the commit counts.** A pipeline that records the same
  commit but should not gate merges (a nightly scan, say) must not set
  `git_commit` on its trails, or must pass the gate. A re-run of a flow
  replaces that flow's earlier trail for the commit.
- **One tenant per repository.** Each Fides tenant computes `fides/gate` from
  its own trails and posts it with its own provider token, and the provider
  keeps whichever post came last. Connect a repository to one tenant only:
  two tenants posting to the same repository and commit overwrite each
  other's verdict.
- **Refresh.** The status is recomputed on every attestation, every recorded
  approval and every new trail with a commit on any of the commit's trails. Creating a waiver or
  editing a control refreshes it only on the next attestation or approval.
- **New `trail.changed` event.** Each attestation, approval and trail created
  with a commit commits one.
  Webhooks subscribed to all event types and the Splunk/OTLP forwarders
  receive it.
- **Switch off.** `FIDES_GITSTATUS_GATE=false` stops `fides/gate` posts.
  Switch branch protection back to `fides/compliance` first: commits that
  require `fides/gate` would otherwise wait for it forever.

## Admission: positive evidence and digest pinning

Two new admission checks (#575):

- **No evidence.** A registered image whose trail has no attestations, or
  that has no trail, fails. Before, it was admitted as compliant.
- **Unpinned.** An image reference that is not `<name>@sha256:<64 hex>`
  fails. Before, it was admitted with a warning, even in enforce mode.

Nothing is denied on upgrade. The new setting `FIDES_ADMISSION_STRICT`
decides what the new checks do, next to `FIDES_ADMISSION_MODE`:

- `audit` (the default; also unset, empty or an unknown value): the new
  checks only warn and log a would-deny. The old checks (shadow,
  non-compliant) behave as before.
- `enforce`: in enforce mode the new checks deny too.
- `off`: the new checks are skipped, as before this release. They are not
  counted either, so zero counts mean nothing under `off`.

Audit mode never denies, whatever `FIDES_ADMISSION_STRICT` says.

To switch on:

1. Upgrade and leave `FIDES_ADMISSION_STRICT` unset.
2. Count would-denies per namespace from the server log lines
   (`admission: would-deny check=… namespace="…"`), with the query in
   [Kubernetes admission webhook](features.md#28-kubernetes-admission-webhook).
   The `fides_admission_would_deny_total` counter is labelled by check only,
   so it shows the overall trend but cannot be filtered by namespace.
   Pin the images that show up by digest, and record evidence for them.
3. When the gated namespaces show no would-denies, set
   `FIDES_ADMISSION_STRICT=enforce` and roll the server out.

To roll back, set `FIDES_ADMISSION_STRICT=audit` (or `off`) and roll the
server out again. Nothing is stored, so there is nothing to undo.

## Scanner payloads carry `vulnerabilities[]`

- **New payload key.** `fides attest trivy|snyk|sarif` (and the new
  `fides attest grype`) now add `vulnerabilities[]` to the payload: every
  finding at every severity. `format`, `compliant`, `summary` and
  `findings[]` are byte-identical to before, so jq rules that read those
  keys are unaffected.
- **Strict schemas: update first.** The server validates an attestation
  JSON Schema against the whole payload. A schema on `trivy`, `snyk` or
  `sarif` that sets `additionalProperties: false` turns a clean scan
  non-compliant once the key appears. Allow `vulnerabilities` in the schema
  before upgrading the CLI, or pin the previous CLI until you have.
- **1 MiB schema limit.** On a type with a schema, a payload over 1 MiB
  fails validation (`schema_work_limit`). Large scans grow by about 200
  bytes per finding; if yours would cross the limit, pin the previous CLI
  until the schema is dropped or the scan is split.
- **Whole-object jq rules.** A rule that tests `keys` or `length` of the
  whole payload sees one more key.

## Strict attestation schemas

A new tenant setting, `strict_attestation_schemas`, makes unchecked evidence
fail (#572). It is off by default, and nothing changes until an Admin turns
it on.

- **What it does.** With the setting on, an attestation reported through
  `POST /api/v1/attestations` whose type has neither a JSON Schema nor jq
  rules is stored non-compliant, with the validation error
  `schema_missing`. Today such evidence counts as compliant, even a
  `fides attest junit` payload that says `"compliant": false`.
- **Read the report first.** Run `fides attestation-type schemaless`, or
  call `GET /api/v1/attestation-types/schemaless`. For each listed type,
  register a JSON Schema or a jq rule. The rule `.compliant == true` covers
  the CLI's normalized `junit`, `trivy` and `snyk` payloads.
- **The report lists candidates, not a prediction.** Its trails are those
  on which the type is met today. Its controls are those that require the
  type, but a control that is waived, or already failing or missing
  another type, does not change verdict.
- **Turn it on** with `POST /api/v1/tenant/attestation-settings` and the
  body `{"strict_attestation_schemas": true}` (Admin). Turn it off the
  same way with `false`.
- **Upgrade every ingest replica first.** A replica still on an older
  release ignores the setting.
- **New attestations only.** Stored verdicts are never rewritten. A trail
  keeps passing on old evidence until a new attestation of that type lands
  on it. An ingest already in flight when the setting changes may still
  record under the old value.
- **Exempt types.** Server-written types and `code.authorship` (which has
  its own built-in check) are never affected. The report may list
  `slsa-provenance` rows written by `fides attest fetch`, which the setting
  never changes.
- **Rolling back.** The stored setting survives a rollback, and a later
  roll-forward applies it again. Clear it before rolling back if it must
  stay off.

## fides-mcp is read-only by default

- **Write tools need an opt-in.** `fides-mcp` now lists and runs only read
  tools unless you set `FIDES_MCP_WRITE=true` (or pass `--write`).
  `--read-only=false` and `FIDES_MCP_READ_ONLY=false` no longer enable
  writes. To turn writes on, remove `--read-only` from `args` and unset
  `FIDES_MCP_READ_ONLY`, which still win, and prefer the env variable over
  `--write`.
- **Service-account keys only.** `fides-mcp` refuses to start when
  `FIDES_API_TOKEN` does not start with `fides_`, which catches the
  server's static token, the one that acts as Admin. This is a prefix check,
  not credential validation: a static token that happens to start with
  `fides_` passes it, and an API without this release still treats it as
  Admin. Issue a read-only Viewer key for reads, or a Writer key for write
  mode (see [mcp-server.md](mcp-server.md)). The CLI and CI keep using the
  static token unchanged.
- **Never Admin through `fides-mcp`.** The API treats an Admin credential
  presented by `fides-mcp` as Writer, and never lets it record approvals on
  someone's behalf. So `create_flow` returns 403: create flows in the
  portal (**Create flow**) or with `POST /api/v1/flows` and an Admin
  credential.
- **Order.** The Writer cap lives in the API: a new `fides-mcp` against an
  older API keeps the key's full role. Upgrade the API first, then
  `fides-mcp`. Roll back `fides-mcp` first, then the API. Before running an
  older `fides-mcp`, remove `--write` (the old binary exits on an unknown
  flag); it starts in write mode again, so add `--read-only` to keep reads
  only.

## Artifacts stay on their trail

- A digest bound to one trail and reported into another now gets `409` with the bound trail's id, and nothing changes.
- Same-trail re-reports and replays are unchanged, and a report without `--trail` no longer clears the binding.
- A pipeline that rebuilds identical bytes on a new commit (see `docs/ci-provenance.md`, "stable across content-identical rebuilds") should skip the report, or attest against the trail named in the `409`.
- Bindings moved before this release are not detected.

## Impact and CRA incident scope

- **Running environments only (#579).** `fides impact`, `GET /api/v1/impact`
  and the CRA incident report (`GET /api/v1/reports/cra-incidents`) now list
  only environments whose latest snapshot contains the artifact. Archived
  environments are excluded. Results may shrink, and that is the fix.
- **`since` changed meaning.** It is now the first sighting of the runtime
  digest in that environment.
- **`snapshot_at` is new.** It is the time of the environment's latest report.

## Reserved attestation types

`POST /api/v1/attestations` now refuses six attestation types with
`403 Forbidden`, for every caller, Admin included (#569). Only the server
writes them, from data it checks itself. Before this, a Writer key could
post them with any payload, and gates and audit packs counted them as
server evidence, so a forged `segregation-of-duties` verdict passed the
change gate.

| Type | How it is recorded instead |
|---|---|
| `segregation-of-duties` | Computed on each `POST /api/v1/trails/{id}/approvals` and change-gate call |
| `flag.changed` | `POST /api/v1/flags/changed` (`fides flag record`) |
| `branch-protection` | `POST /api/v1/verify-branch-protection` (`fides attest branch-protection`) |
| `servicenow-change` | Recorded by the ServiceNow change integration |
| `cra.submission` | Recorded when a CRA filing is submitted |
| `vuln-exposure` | Written by the exposure matching job (#592) |

A report with an empty `type_name` whose `name` is one of these types is
refused too, because the ServiceNow GRC sink matches controls on the name
when the type is empty.

`slsa-provenance` is not reserved: `fides attest slsa` still posts it.

Existing rows are not changed. To find v2 ledger rows of these types that
came through the ingest API rather than from the server, run:

```sql
SELECT id, trail_id, type_name, created_at
FROM attestations
WHERE type_name IN ('segregation-of-duties','flag.changed','servicenow-change','branch-protection','cra.submission','vuln-exposure')
  AND evidence_inputs IS NOT NULL
  AND jsonb_typeof(evidence_inputs->'signed_by') = 'string';
```

Only v2 rows can be classified this way: rows written before ledger v2
(`evidence_inputs IS NULL`) do not record where they came from.

LLM assessments now record the provider and model that actually ran
(`ollama`, `llamacpp`, `gemini`), instead of `local`/`llama3` for every
assessment. llama.cpp's model is recorded as `unspecified`, and a model
name longer than 100 characters is cut to fit the column.

## Admission webhook

- **Enforce mode now denies when the tenant is missing.** With
  `FIDES_ADMISSION_MODE=enforce` and an empty or invalid `FIDES_ADMISSION_ORG_ID`,
  the webhook denies every Pod instead of allowing it, and the server logs a
  warning at startup. Audit mode still allows; its warning is returned in each
  admission response, not logged at startup.
- **Optional caller token.** Set `FIDES_ADMISSION_TOKEN` (at least 32 random
  characters, e.g. `openssl rand -hex 32`) and point the webhook at
  `/api/v1/admission/validate/<token>`. A wrong token gets an empty 404. Once
  the token is set, the tokenless `/api/v1/admission/validate` also returns 404.
  A token shorter than 32 characters makes the webhook refuse every request.
  While the token is unset the tokenless path works as before, and the server
  warns at startup that it is unauthenticated. A later release will require the
  token.
- **Cutover.** Setting the token and repointing the webhook can't be atomic
  across a rolling update. Requests that reach a replica expecting the other
  path get 404, and the webhook's `failurePolicy` decides them: `Ignore` admits
  the Pod without a verdict, `Fail` rejects the create. A controller may try
  again on its next reconcile, but a Pod created directly stays absent until
  its caller resubmits it. Do the change in a quiet window, watch the API
  server's webhook errors, and resubmit any creates that failed. To roll
  back, reverse the order: point the webhook at the tokenless path, then unset
  the token.
- Keep the webhook on the in-cluster service, not an ingress: ingress and load
  balancer access logs would record the token. The reference manifest
  `kubernetes/admission-webhook.example.yaml` includes a NetworkPolicy example.
- **Where the token can still appear.** When the API server can't reach Fides
  (TLS failure, timeout, connection refused), Kubernetes puts the full webhook
  URL, token included, in its error text. That text goes to the API server
  logs (on EKS, the control-plane logs if enabled) and, with
  `failurePolicy: Fail`, back to whoever created the Pod. Fides can't redact
  it: the error is produced before the request arrives. The token only guards
  admission verdicts, but treat it as exposed after any webhook outage: rotate
  it with the cutover steps above, and restrict who can read control-plane
  logs.

## Attestation evidence commitments

Apply migration `0034_attestation_evidence_commitments.sql` before starting
the new server if auto-migration is disabled.

Version 2 is now the default for new attestations. Before upgrading writers,
upgrade every reader that verifies the ledger (the server, the `fides` CLI and
any offline audit-pack verifier) to a release that includes #556. To hold
writers on version 1 for one more release while readers catch up, set
`FIDES_LEDGER_EVIDENCE_V2=false`; the server logs a warning at startup while
it is set. Any other value, or no value, writes version 2. The opt-out will be
removed in a later release.

New version 2 entries bind attachment identities, SHA-256 digests, artifact
and signer metadata, and the policy definition used for the attestation.
Earlier hashes and timestamps retain their original format. Keep compatible
readers available once version 2 has been written.

## Offline evidence recording

Apply migration `0030_recording_operations.sql` before starting the new server
if auto-migration is disabled. Upgrade all servers behind the Fides endpoint
before enabling CLI fail-open. Keep the recording table and queued files when
rolling back. Resume replay with a server that supports idempotent recording.

## Custom attestation schemas

Apply the database migrations before upgrading the server if auto-migration
is disabled. A previously stored schema that cannot be compiled now makes
new attestations of that type non-compliant. A tenant administrator can update
the type with a valid Draft 2020-12 schema or clear its schema. Historical
attestations retain their original verdicts and payloads.

## Per-sink outbox delivery

Drain and stop every old dispatcher before enabling the new dispatchers.
Apply migration `0028_event_deliveries.sql` before starting the new workers
if auto-migration is disabled. All workers should register the same stable sink
names. The first worker to schedule a pending event freezes its sink set.
Keep those names available until their outstanding deliveries finish.
Legacy pending events retain their retry count and schedule. A sink that
already received a partly delivered legacy event may receive it again.
Delivered and dead legacy events retain their history.

The dispatcher uses both outbox tables across tenants without RLS. If the
migration owner and runtime role are separate, verify the runtime role can
read, insert, and update both tables. The setup script and chart configure
default grants for future tables created by the configured owner. For manual
installs, apply the grant as the migration owner using your runtime role name.

```sql
GRANT SELECT, INSERT, UPDATE
    ON integration_events, integration_event_deliveries TO fides_app;
```

For rollback, drain the new workers and preserve both tables. Reconcile or park
events with outstanding deliveries before starting an old worker. The old
dispatcher can resend to sinks that already finished. Prefer a forward fix
once workers using different models have processed the same queue.

## v0.8.3

### A published binary now creates a CMDB CI, where it previously created nothing

An artifact reported with `--type binary` (or `tarball`, `jar`, `file`) was
silently dropped by the ServiceNow CMDB sink. The class switch matched only the
container types and fell through to a bare `return nil`, so the event was
recorded as delivered, no CI was created, and nothing was logged. A change could
anchor to nothing while looking entirely healthy.

Those artifacts now become **`cmdb_ci_spkg`** (Software Package) records, with
the full digest in `short_description` and dedupe by a `LIKE` on it — the same
convention every other digest-bearing CI here uses. Container images are
unaffected, and an absent `--type` still means `docker`, so nothing already
reported is reclassified.

**Nothing to do if you do not run the CMDB sink** (`FIDES_SNOW_CMDB_ENABLED`),
or if you only ever report container images.

**If you do**, expect new `cmdb_ci_spkg` records to start appearing for
binaries. Check that the integration user can write that table before upgrading:

```text
GET /api/now/table/cmdb_ci_spkg?sysparm_limit=1
```

If writes are denied, the failure is now *visible* rather than silent — the
event returns an error, retries 8 times with exponential backoff, and is
dead-lettered with the reason in `integration_events.last_error`. That is the
intended trade: a dead-lettered event you can find beats a delivery that
reported success and did nothing.

Note that `cmdb_sw_component_install` is deliberately **not** used, though it is
the instinctive place to model a published jar. It is Discovery/SAM-owned in the
CMDB Data Foundation and write-guarded: the Table API returns 403 even for an
active admin with `admin_overrides` set on every ACL, and IRE refuses it with
`IDENTIFICATION_RULE_MISSING`.

## v0.8.2

### Seven more tables came under row-level security

`artifact_vulnerabilities`, `control_exceptions`, `sbom_components`,
`service_owners`, `trail_anchors`, `training_records` and `vex_statements` now
carry a `tenant_isolation` policy. They always had an `org_id` and were always
scoped in-query; what changed is that the database enforces it too. A gate now
fails the build if a future table with `org_id` arrives without one
(`TestEveryOrgScopedTableHasAnRLSPolicyIntegration`).

**Nothing to do if `FIDES_RLS_ENABLED=false`, or if you connect as a
superuser** — no policy is enforced in either case.

**Where RLS is effective**, this is the same rolling-update shape as v0.8.0, and
smaller: a pod that reads one of those seven on a connection with no tenant set
now sees zero rows rather than all of them. Every read of them in Fides is a
request-path query that sets the tenant, so this only bites something outside
Fides reading those tables on a pooled connection — a reporting job, a BI tool,
a hand-written script. If you have one, give it a superuser role or set
`app.current_org` before it queries.

Three tables are deliberately **not** covered and must never be:
`sessions`, `service_accounts` and `integration_events`. Each is read before the
tenant is known — a session is looked up *to discover* its org — so a policy
there hides every row and breaks login, API keys, or event delivery
respectively. The gate above asserts their absence rather than tolerating it,
because that mistake has been made here before.

## v0.8.0

### The TSA endpoint must be one you configured

`POST /api/v1/trails/{id}/anchor` accepts a `tsa_url` in its body. It no longer
supplies a destination — it **selects** one:

- **`FIDES_TSA_URL`** is the default, used when `tsa_url` is absent; and
- **`FIDES_TSA_URLS`** (comma-separated) offers further endpoints callers may
  choose between.

A `tsa_url` that does not match one of those exactly is refused, and what
reaches the network is the string **as you configured it**, not the one that
arrived in the request.

**Nothing to do if callers rely on the server's TSA** — an absent or matching
`tsa_url` behaves as before. **If callers pass their own**, list those endpoints
in `FIDES_TSA_URLS`.

#### Why matching is not enough on its own

An earlier version of this allowed any URL on an approved *host*. That still let
the caller supply the path, the query and the userinfo — so
`https://tsa.example/../../collect?leak=1` passed a host check while being a
different request entirely. Substituting our own copy after matching is what
ends that: the request chooses among endpoints, and cannot describe one.

It also matters more than a dial guard here. The guard stops a request landing
on an internal address however the name resolves; it has nothing to say about a
caller naming a host they control on the public internet, and a timestamp
request carries a trail's chain-head hash.

#### An internal TSA on a private address no longer works

The dial guard mentioned above is enforced at connection time and has **no
opt-out**: loopback, RFC1918 private ranges, link-local (which covers the cloud
metadata endpoint) and the unspecified address are all refused, whatever the
hostname resolves to. Carrier-grade NAT (`100.64.0.0/10`) is deliberately not
blocked, so a TSA reached over a tailnet still works.

If you run your own RFC3161 timestamp authority on an internal address —
`https://tsa.internal` resolving to `10.0.x.x`, say — **anchoring stops
working on this version and there is no flag to re-enable it.** Either publish
the TSA on a routable address or reach it over a tailnet. Trails still record
and verify without an anchor; `verify-chain` reports the anchor as absent
rather than failing.

### Tenant isolation (RLS) is on by default

`FIDES_RLS_ENABLED` used to be opt-in. It is now **on unless you set it to
exactly `false`** — a typo leaves the backstop in place rather than silently
removing it.

**Why it changed.** With RLS off, the request connection is unscoped, so a
handler that forgot to filter on the caller's organization had no isolation at
all. Four separate cross-tenant defects were found that way in a single day
(#456, #457, #458, #460). Every handler scopes its own queries now; a backstop
exists for the fifth one nobody found.

**Nothing to do if you already set it.** An explicit `true` or `false` is
honoured exactly as before.

#### It does nothing unless you connect as a non-superuser

A PostgreSQL superuser ignores every row-level security policy, including
`FORCE ROW LEVEL SECURITY`. So does any role holding `BYPASSRLS`. The stock
`postgres` image creates `POSTGRES_USER` as a superuser — which means the
obvious deployment applies the policies, sets the tenant on every request, logs
`RLS policies applied`, and isolates nothing.

Measured, rather than assumed:

| connection | rows visible |
|---|---|
| non-superuser, tenant not set | **none** |
| non-superuser, tenant set | its own |
| superuser, either way | **everything** |

**The server now refuses to start.** On startup it checks whether the policies
can constrain its own connection and, if they cannot, it stops with an error
naming the role and both ways forward.

This was a warning first, and a warning was the wrong shape. The deployment it
fires on is precisely the one that believes it has database-level isolation and
does not — and a `WARNING` at boot is read by nobody three weeks later, sitting
directly beneath a cheerful `RLS policies applied`.

It is safe to adopt because it only fires when RLS is switched **on**. A
deployment that has deliberately turned it off never reaches the check. Every
boot this interrupts is one claiming an isolation it does not have.

If you are that deployment, you have two ways forward and the error message
carries both:

1. **Connect as a role RLS can constrain** — not a superuser, no `BYPASSRLS`.
   The recipe is below.
2. **Set `FIDES_RLS_ENABLED=false`** and run on handler-level scoping alone.
   This is a real option rather than a workaround — the handlers scope every
   query themselves, and that is the primary control. The point of making it
   explicit is that it becomes a decision someone typed, instead of a line in a
   log nobody read.

To make it real, connect as a least-privilege role — the recipe is commented at
the top of `schema-rls.sql`:

```sql
CREATE ROLE fides_app LOGIN PASSWORD '…' NOSUPERUSER NOBYPASSRLS;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO fides_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO fides_app;
GRANT CREATE, USAGE ON SCHEMA public TO fides_app;
GRANT <table owner> TO fides_app;   -- e.g. GRANT postgres TO fides_app
```

The last two grants are the ones that are easy to leave out and impossible to
skip. This same role applies the policies on every boot, so it needs `CREATE` on
the schema (for the helper function) and ownership of every table (for `ALTER
TABLE … ENABLE ROW LEVEL SECURITY`). Grant only the first three and the server
still refuses to start — with `permission denied for schema public`, and then,
once that is fixed, `must be owner of table tenant_auth_configs`.

The Helm chart already does this — its seed job creates `fides_app` and applies
the policies, and `rls.enabled` has always defaulted to `true`. `docker-compose`
deliberately leaves RLS off, because it connects as `POSTGRES_USER` and enabling
it there would now stop the stack from booting over something unfixable without
a second role.

#### A rolling update can see an empty database

**This is the one to plan for.** The policies are applied at startup, and they
match on a tenant the application sets per request. A pod still running with RLS
*off* does not set it, so once a new pod has applied the policies that old pod
matches nothing: every tenant query returns no rows, and it will not report an
error while doing it.

It only bites where RLS is effective — that is, wherever the connection is not a
superuser and does not hold `BYPASSRLS`. Where the connection is a superuser,
nothing changes, because nothing was ever enforced.

Do not read "not a superuser" as "only the Helm chart". On managed Postgres —
RDS, Cloud SQL, Azure Database — the master user you were most likely already
using is typically *not* a superuser and *does* own the tables. That is exactly
the shape that passes the startup check and applies the policies, so such a
deployment can go from no enforcement to full enforcement on its first boot on
this version, without anyone choosing to turn anything on. If you are on managed
Postgres, check before upgrading:

```sql
SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;
```

Two `f`s means this section applies to you.

If your deployment has a maintenance window, take it. Otherwise expect a window,
between the first new pod starting and the last old pod stopping, in which the
old pods answer as though the organization has no data.

#### Rolling back needs more than the variable

**Setting `FIDES_RLS_ENABLED=false` on its own is not a rollback, and on a
least-privilege role it is an outage.** The policies live on the tables, not in
the application. The variable only controls whether Fides sets the tenant on
each request — so with it off, a non-superuser connection sets nothing, matches
nothing, and sees no rows at all. That is the same mechanism as the rolling
update above, made permanent.

To actually roll back, do one of:

- **Keep the flag on.** If the concern is a specific bug rather than RLS itself,
  this is almost always the right answer.
- **Set the flag off *and* connect as a superuser again.** Superusers ignore the
  policies, so the deployment behaves as it did before this change — with the
  handlers still scoping every query, which is where isolation actually comes
  from.
- **Set the flag off and drop the policies**, if you want them gone:

  ```sql
  DO $$ DECLARE t text;
  BEGIN
    FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
      EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', t);
    END LOOP;
  END $$;
  ```

  Note that the next boot with the flag on re-applies them; `schema-rls.sql`
  runs on every start by design, so that it can self-heal an older policy set.
