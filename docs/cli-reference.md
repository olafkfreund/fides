# Fides CLI Reference

Set `FIDES_SERVER_URL` and `FIDES_API_TOKEN` (a static token or a service-account
key). Optionally `FIDES_ENCRYPTION_KEY` to encrypt attestation payloads.

## Exit codes (gate commands)

Every gate command follows one convention so CI can tell "policy said no" apart
from "the command broke":

| Code | Meaning |
|------|---------|
| `0` | OK — success / verified / compliant |
| `1` | Error — operational failure (usage, network, parse); no verdict reached |
| `2` | Violation — the gate completed and the verdict is FAIL |

Gate deploys on `2`. Applies to `assert`, `verify-image`, `change-gate`,
`verify-chain`, `env verify`, `allowlist check`. (`assert` now exits `2` on
non-compliance — previously `1`.)

## Pipeline (build/CI)

| Command | Purpose |
|---|---|
| `fides trail start --flow <id> --trail <name> [--repository --commit --branch --message --committer <email>] [--committed-at <RFC3339>]` | Begin a build trail (`--committer` records commit-metadata identity for segregation-of-duties; `--committed-at`, or auto-derived from `--commit` via git, records the commit timestamp for true code-to-prod DORA lead time) |
| `fides artifact report --org <id> --trail <id> --sha256 <hex>\|--file <path> --name <n> --type docker` | Register an artifact |
| `fides attest --trail <id> --name <n> --type <t> --payload <json\|file> [--attachments a,b] [--encrypt]` | Generic attestation. The server-only types `segregation-of-duties`, `flag.changed`, `servicenow-change`, `branch-protection` and `cra.submission` are rejected with 403 |
| `fides attestation-type create --name <n> [--schema <file.json>]` | Register a custom attestation type with an optional Draft 2020-12 JSON Schema |
| `fides attestation-type list` | List the organization's attestation types |
| `fides attestation-type get\|delete --id <id>` | Inspect or delete an attestation type |
| `fides attestation-type update --id <id> [--schema <file.json>\|--clear-schema]` | Update an attestation type, replace its schema, or remove its schema |
| `fides attestation-type schemaless` | List schema-less attestation types in use, with the trails and controls the strict setting may affect |
| `fides attest junit\|snyk\|trivy\|grype\|sarif\|slsa --trail <id> --file <report> [--name --artifact-sha]` | Parse a report into an attestation (SLSA in-toto provenance records under type `slsa-provenance`) |
| `fides attest sbom --file <bom.json> --artifact-sha <hex> [--trail <id> --name]` | Ingest a CycloneDX/SPDX SBOM (auto-detected); persists a component per package, linked to the artifact (`--trail` optional — resolved from the artifact) |
| `fides attest fetch --trail <id> --artifact-sha <hex> [--provider github\|gitlab] [--repo <owner/repo>]` | Ingest platform-native GitHub/GitLab SLSA attestations for an artifact (records under type `slsa-provenance`) |
| `fides attest authorship --trail <id> [--commit <ref>] [--reviewer <name>]` | Record a `code.authorship` attestation from the commit's git trailers (human vs AI-agent author, reviewer). AI-authored changes without a human reviewer are non-compliant, so a control requiring `code.authorship` holds the change gate |
| `fides assert --sha256 <hex>` | Check recorded control verdicts by artifact digest |
| `fides verify-image --sha256 <hex> --signer <identity> [--issuer <oidc-issuer>] [--key <pubkey.pem>] [--image <repo> \| --bundle <path>] [--trail <id>]` | Verify a container image's cosign signature — keyless (OIDC identity+issuer) or key-based (`--key`) — and optionally record a `cosign-verification` attestation (deploy gate; exits 2 on failure). `--image ghcr.io/org/name` resolves the signature straight from the registry; `--bundle` uses a pre-fetched one (offline/air-gapped) |
| `fides verify-chain --trail <id>` | Verify the tamper-evidence chain (exit 2 if broken); also reports the external RFC3161 anchor status (`external_anchor`) if the trail was anchored |
| `fides anchor --trail <id> [--tsa <url>]` | Anchor the trail's chain head to an external RFC3161 timestamp authority (proves the head existed at a point in time, independently of the Fides DB). TSA URL from `--tsa` or the server's `FIDES_TSA_URL`; a `--tsa` value must match `FIDES_TSA_URL` or one of `FIDES_TSA_URLS` |
| `fides audit --trail <id> [--output <file.zip>]` | Download the trail audit package |
| `fides audit --signed --trail <id> [--output <file.zip>]` | Download the signed audit ZIP and its detached signature |
| `fides verify-pack <file.zip> --archive-key <public.pem>` | Verify a signed audit pack offline with [local auditor trust](verifying-a-fides-audit-pack.md) |

`fides assert` exits `0` for a compliant verdict, `2` for a non-compliant verdict,
and `1` for a missing digest, unsupported selector, transport, HTTP, or response error. Omit `--policy`
because named policy selection is unsupported. A non-empty `--policy` exits
`1`. The underlying `GET /api/v1/compliance` route takes `sha256` and returns
HTTP `400` for a non-empty `policy` query parameter.

### Record evidence during a server outage

Set `FIDES_FAIL_OPEN=true` or use `--fail-open` on a supported recording
command. Supported commands include `trail start`, `artifact report`, direct
and file-based `attest` commands, `attest authorship`, and `model register`,
`model attest`, and `model inference-log`. A temporary connection failure or
HTTP `502`, `503`, or `504` can trigger queuing. An authentication or request
error remains a failure. The command only returns success after it durably
saves the request and attachment bytes and prints a warning to stderr.

Run `fides replay` with the same Fides server URL and credential after service
returns. The queue stores a credential fingerprint. Drain the queue before
rotating the credential. Replay confirms the record before removing it from
the queue. Pass the `offline:<UUID>` from `trail start --quiet` to other
supported recording commands. Replay submits the trail first and resolves the
reference to the server UUID.

The queue defaults to `fides/recordings` under the user's config directory.
Set `FIDES_SPOOL_DIR` to an absolute directory owned by the CLI user with
mode `0700`. Keep it on a persistent, private volume if CI uses disposable
runners. The queue can contain sensitive evidence. Retain it until replay
succeeds. Use a server version that supports idempotent recording before
enabling fail-open.

Gate commands such as `assert` and `change-gate` still fail when they cannot
obtain a verdict.

## Runtime snapshots

| Command | Purpose |
|---|---|
| `fides snapshot docker --env <id> [--container <n>]` | Docker runtime |
| `fides snapshot k8s --env <id> [--namespace <ns>]` | Kubernetes (via kubectl) |
| `fides snapshot ecs --env <id> --cluster <name>` | AWS ECS (via aws CLI) |
| `fides snapshot lambda --env <id>` | AWS Lambda (via aws CLI) |
| `fides snapshot cloud-run --env <id> --service <name> --region <region> [--project <project>]` | Cloud Run serving revisions (via gcloud) |
| `fides snapshot azure-apps --env <id> --resource-group <group> --app <name>` | Azure App Service or Functions app (via Azure CLI) |
| `fides snapshot s3 --env <id> --bucket <name> [--prefix <prefix>]` | S3 object content manifest (via AWS SDK) |

### Runtime evidence and incomplete reads

Snapshot digests identify the runtime artifacts or object contents the
collector can verify. Docker, Kubernetes, ECS, and Lambda skip individual
entries whose digest cannot be verified. Cloud Run, Azure App Service, and
S3 fail the command if collection is incomplete.

Two AWS cases where that happens, both outside Fides' control:

- **ECS reports `imageDigest` only for images pulled from a private Amazon ECR
  repository.** For Docker Hub, public ECR, GHCR or any other registry AWS omits
  the field ([containers-roadmap#1640](https://github.com/aws/containers-roadmap/issues/1640)).
  Those containers are skipped. To get full coverage, pull through private ECR.
- **Lambda container functions** are resolved through `aws lambda get-function`
  → `Code.ResolvedImageUri`, which is the ECR digest Lambda pinned at deploy
  time. This costs one extra API call per image function, and needs
  `lambda:GetFunction` in addition to `lambda:ListFunctions`. Zip functions use
  `CodeSha256` and need no extra call.

> `CodeSha256` is **not** the image digest for container functions. It is the
> hash of the function's *deployment package*, which for `PackageType: Image` is
> Lambda's own optimized copy — AWS states it is "not the same key that's used
> to protect your container image in Amazon ECR". It is 64 hex characters, so it
> looks exactly like a digest and passes every format check while never matching
> the artifact the build registered.

## Environments, policies, approvals

| Command | Purpose |
|---|---|
| `fides allowlist add\|list\|check\|remove --env <id> [--sha <hex>\|--image <ref>] [--reason <r>]` | Per-environment artifact approvals (`check` exits 2 if not approved). `add` **requires** `--reason` — the entry records an accepted risk, and one with no stated justification cannot be evaluated by an auditor later — plus either `--sha <hex>` or `--image <ref>`, which resolves the digest from the registry so you do not have to read it out of a pod's `imageID` by hand. For a multi-arch tag that resolves to the **index** digest, which is what a runtime reports. The approver comes from the authenticated principal and is never blank, including for machine credentials. |
| `fides flow list \| trails --flow <id> \| artifacts --flow <id>` | List flows and their trails / artifacts |
| `fides flag record --flag-key <key> --env <env> --from <state> --to <state> [--actor --source unleash\|flagsmith\|manual --flow <id>]` | Record a feature-flag change as a `flag.changed` attestation on a per-change trail (governs flag flips like deploys) |
| `fides flag list [--limit N]` | List recent feature-flag changes (flag_key, env, state, actor, compliant) for auditors |
| `fides policy create --name --rules-file \| delete --id \| generate --framework --description` | Global policies: create, delete, and AI-draft rules (via the LLM) |
| `fides policy add\|list\|check --env <id> [--name --require t1,t2 --if-tag --if-value --trail]` | Environment policies (`check` exits 2 on non-compliance) |
| `fides env create --name <n> [--type k8s\|docker\|ecs\|lambda\|server] [--description <d>] [--tier production\|staging\|dev]` | Register an environment. Upserts on name, and re-registering un-archives it |
| `fides env list` | List live environments (archived ones are hidden) |
| `fides env archive --env <id>` | Retire an environment from the compliance picture. It leaves the control-coverage denominator, the OSCAL report, the `--all-environments` target list and the default listing — but keeps its snapshots, policies and allow-lists, and still resolves by id. Coverage divides by the number of live environments, so a CI suite that creates one per run and deletes none drags every control's coverage down for reasons that have nothing to do with compliance |
| `fides env unarchive --env <id>` | Put it back |
| `fides env set-tier --env <id> --tier production\|staging\|dev` | Set an environment's lifecycle tier (Admin). Fides never infers it from the runtime type. Re-registering with `env create` and no `--tier` keeps the stored tier |
| `fides env diff --env <id> [--from <snap> --to <snap>]` | Diff two snapshots |
| `fides env diff --env <id> --reevaluate-change CHGxxxx [--from --to]` | Post-approval drift re-evaluation: diffs snapshots and, if drift is detected, escalates the ServiceNow change's risk + posts a work note (exits 2 on drift) |
| `fides env verify --env <id> --server <mcp-name> [--tool get_pods] --rule <jq> [--rule …] [--rules-file <f>]` | Ask the runtime MCP sensor about the live environment and gate on jq rules (exits 2 if non-compliant). `--rule` is repeatable |
| `fides logical-env create\|list\|add-member\|state [--name --id --env]` | Logical (aggregate) environments |
| `fides remediation propose\|list\|get\|approve\|reject\|apply [...]` | Policy-driven auto-remediation: propose a fix, then approve/reject/apply it |

## Local diffing (no server required)

Both read files on disk and print a diff; neither talks to a Fides server, so
they work in a pipeline before anything has been recorded.

| Command | Purpose |
|---|---|
| `fides sbom diff <old.json> <new.json> [--json]` | Diff two SBOMs: components added, removed and version-changed. CycloneDX, SPDX and Syft JSON |
| `fides vuln diff <baseline.json> <current.json> [--format trivy\|snyk\|sarif] [--fail-on-new]` | Diff two scan reports and report NEW CVEs. `--fail-on-new` exits 2, so a build can be gated on regressions rather than on a total count that never reaches zero |

## Controls, frameworks & change gate

| Command | Purpose |
|---|---|
| `fides control import --framework <SOC2\|ISO27001\|NIST-800-53\|PCI-DSS\|DORA\|PSD2\|SOX\|SLSA\|CRA>` | Adopt a regulated framework's control catalog (idempotent). `SLSA` is a supply-chain integrity catalog requiring `slsa-provenance`, `cosign-verification`, and `sbom-cyclonedx` evidence |
| `fides control frameworks` | List the available framework catalogs |
| `fides control coverage` | Show each control's evidence + environment coverage |
| `fides control timeline [--key <key>] [--days N]` | Continuous control-test evidence feed: each control's evidence events over time (default 90d) + latest derived status (passed/failed/missing), from the immutable attestation chain |
| `fides control enforce --key <key> --env <id>` / `--all-controls --all-environments` | Enforce control(s) — create enabled environment policies requiring their evidence types, raising coverage (idempotent) |
| `fides control add --key --name [--framework --require t1,t2]` | Add a custom control |
| `fides report --framework <name> [--format oscal]` | Auditor-ready per-framework report (control-by-control evidence + coverage); `--format oscal` emits a NIST OSCAL 1.x assessment-results JSON document instead (e.g. for FedRAMP 20x submission) |
| `fides report --cra-incidents [--hours N]` | EU CRA 24h reporting set: exploitable vulnerabilities (VEX-suppressed excluded) discovered in the window, with affected artifacts + running environments |
| `fides cra list` / `fides cra get --case <id>` | List or inspect reporting cases and their deadline history |
| `fides cra create --file <case.json>` | Open an actively exploited vulnerability or severe incident case |
| `fides cra correct --case <id> --file <correction.json>` | Record new milestone information or correct a deadline trigger |
| `fides cra export --case <id> --file <stage.json>` | Save a draft worksheet for filing in the ENISA platform |
| `fides cra submit --case <id> --file <submission.json>` | Record the actual filing that an operator confirms |
| `fides cra candidates [--status open]` | List triage candidates (KEV exposures in production awaiting a decision; not cases) |
| `fides cra candidates confirm --id <id> --awareness <RFC3339> --title <title>` | Admin: open a CRA case from a candidate, with the time you became aware |
| `fides cra candidates dismiss --id <id> --reason <text>` | Admin: record why a candidate is not reportable |
| `fides change-gate --trail <id>` | Evidence-backed approve/hold verdict + 0–100 risk score (exits 2 on HOLD) |
| `fides approve --trail <id> [--reason <r>] [--role approver\|deployer] [--revoke]` | Record (or, with `--revoke`, withdraw) a segregation-of-duties approval (human vs machine; four-eyes = 2 distinct humans); refreshes the trail's `segregation-of-duties` attestation proving committer != approver != deployer. Never counts as the human approval when `FIDES_REQUIRE_HUMAN_APPROVAL=true` (API keys are not a login) |

## EU AI Act model provenance

Reuses trails/attestations — no parallel engine. A model version is a `Trail`
(register it under a `Flow` representing the model); training/eval/audit
evidence and inference/decision events are `Attestation`s of type
`model-provenance` on that trail, so they inherit the existing tamper-evident
hash chain, `fides verify-chain`, `fides audit`, and evidence-attachment
retention (`FIDES_EVIDENCE_RETENTION_DAYS` / S3 Object Lock).

| Command | Purpose |
|---|---|
| `fides model register --flow <id> --version <v> [--repository --commit --branch --framework --risk-category unacceptable\|high\|limited\|minimal --purpose --tags k=v,...]` | Register a model version (Art. 6/13 metadata) |
| `fides model attest --trail <id> --kind training-data\|evaluation\|bias-audit\|... [--summary --findings --metadata --compliant --name --artifact-sha --attachments --encrypt]` | Record training/eval/audit evidence (Art. 10/15) |
| `fides model inference-log --trail <id> --input-hash <sha256>\|--input-file <path> --decision <d> [--output-hash\|--output-file --confidence 0-1 --actor --metadata --name]` | Record an inference/decision event (Art. 12 automatic logging; inputs/outputs are hashed, never uploaded raw) |
| `fides model versions --flow <id>` | List a model's registered versions |
| `fides model timeline --trail <id>` | List a model version's evidence + inference/decision events |

## Search & metrics

| Command | Purpose |
|---|---|
| `fides search artifacts [--sha --commit --name]` | Search artifacts |
| `fides search attestations [--type --trail --compliant]` | Search attestations |
| `fides search components [--purl --artifact --name]` | Search SBOM components — "which artifacts contain component X" |
| `fides exposure [--severity --kev --fixable --environment --tier --running --accepted --vuln --sla breached]` | Open, unsuppressed findings and where they run or ran (see [Exposure](exposure.md)) |
| `fides exposure slas` | Remediation SLA days per severity (see [Exposure](exposure.md)) |
| `fides exposure slas set --critical <d> --high <d> --medium <d> --low <d>` | Replace all four (admin); `0` = no SLA |
| `fides exception create (--control <key> \| --vuln <id> [--package <purl>] [--env <uuid>]) --reason <r> (--days N \| --expires <RFC3339>) [--approved-by <who>]` | Waive a control, or with `--vuln` accept a vulnerability (`--approved-by` required; see [Exposure](exposure.md)) |
| `fides exception list` / `fides exception revoke --id <id>` | List or revoke waivers and acceptances |
| `fides exception import-snyk --file <.snyk> --approved-by <who> [--reason-prefix <text>]` | Import `.snyk` ignores as vulnerability acceptances |
| `fides exposure coverage` | How much of what runs now Fides can judge |
| `fides exposure package --purl <purl> [--below <version>]` | Artifacts that contain a package, what runs now and what ever ran |
| `fides impact --cve <CVE-ID>` | Which artifacts + running environments are affected by a CVE (from ingested trivy/snyk/sarif/grype scans), with VEX-suppressed artifacts excluded |
| `fides impact --backfill` | Re-extract CVEs from existing trivy/snyk/sarif/grype scan attestations into the impact index (admin; idempotent) — for scans recorded before CVE extraction shipped |
| `fides vex --cve <CVE-ID> --status <not_affected\|affected\|fixed\|under_investigation> [--product <sha256>] [--subcomponent <purl>] [--justification <text>]` | Record a VEX statement (`--product`: empty = org-wide, or an artifact sha256; `--subcomponent`: a component purl). `not_affected` suppresses the CVE from `fides impact`; with `FIDES_VEX_V2_ENABLED` the latest, most specific statement decides and `fixed` suppresses too |
| `fides vex import --file <openvex.json>` | Import an OpenVEX document (admin; all or nothing, at most 5 MiB and 10000 statements). Products without a sha256 digest are skipped with a warning |
| `fides metrics [--days N]` | DORA delivery metrics (deployment frequency, change-failure rate, **lead time**, **MTTR**) |
| `fides metrics deployment-frequency [--weeks N]` | Weekly deployment frequency per environment |
| `fides metrics compliance-correlation [--days N]` | Correlate compliance verdicts against delivery outcomes over the window |
| `fides dashboard` | Interactive live TUI of server stats (checks, artifacts, coverage) — no flags |

## Integration & admin config

| Command | Purpose |
|---|---|
| `fides servicenow config\|get\|change-check [...]` | ServiceNow connection + change gate |
| `fides servicenow link-control --trail <id> --change <CHGxxxx> --control <key> [--attestation <id>]` | Record that a ServiceNow change implemented a Fides control via a specific attestation (writes the reference back onto the change_request) |
| `fides servicenow mcp servers\|lookup\|tools\|call [...]` | Consume ServiceNow's MCP server: discover servers, governed record lookup (CMDB/change/GRC), list/call governed tools. See [servicenow-mcp.md](servicenow-mcp.md) |
| `fides servicenow grounding --change <CHGxxxx>` | Authoritative grounding pack (control-coverage + evidence + risk + a natural-language summary) for a change, to ground ServiceNow Now Assist. See [servicenow-now-assist-grounding.md](servicenow-now-assist-grounding.md) |
| `fides slack config --secret-path <ref> [--disable]` | Slack notifications |
| `fides git-provider config --provider <github\|gitlab\|bitbucket\|azure-devops> --host --api-base --token-path [--inbound-secret-path]` | Git provider (commit status + inbound webhooks) |
| `fides webhook config --name --url --secret-path [--events] [--disable]` | Outbound signed webhook |
| `fides service-account create\|list\|issue-key\|revoke-key [...]` | Service accounts + API keys |
| `fides user set-password --user <id> --password <pw>` | Set a user's local password |

## AI tools (MCP)

Fides ships **`fides-mcp`**, a Model Context Protocol server so Claude Code, Cursor, and Claude Desktop can query your compliance data (flows, environments, artifacts, attestations, controls coverage, deployment frequency) **and read the Fides docs** in-conversation. See **[mcp-server.md](mcp-server.md)**.

See [features.md](features.md) for worked examples of each.
