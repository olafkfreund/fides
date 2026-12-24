# Fides — Database Seeding & Brand-New Setup

This is the complete, do-it-once guide to stand up Fides on a fresh cluster or
host. It covers the database, the Row-Level Security (RLS) application role, the
first organization (tenant), and the admin login.

> **Why the extra role?** Fides enforces Postgres RLS for tenant isolation, so
> the application connects as a **least-privilege `fides_app` role** (not a
> superuser). `scripts/setup-db.sh` creates it for you.

## 1. Prerequisites

- PostgreSQL 15+ reachable from the API server.
- A database (default name `fides`) owned by an admin role (e.g. `fides_user`)
  used only for setup and migrations.
- `psql` and `openssl` on the machine running the setup script.

## 2. Seed the database (one command)

Run the bootstrap script as the **owner** role. It applies the schema, creates
the `fides_app` RLS role, applies the RLS policies, and seeds the first org:

```bash
PGHOST=<db-host> PGPORT=5432 PGUSER=fides_user PGPASSWORD=<owner-pw> PGDATABASE=fides \
ORG_NAME="Acme Corp" FIDES_APP_PASSWORD="<pick-a-strong-password>" \
./scripts/setup-db.sh
```

It is **idempotent** — safe to re-run. It prints the two values you need next:

```text
FIDES_API_ORG_ID = 4e70c5ad-...        # the tenant UUID
DB_DSN           = host=... user=fides_app password=... dbname=fides sslmode=disable
```

If you omit `FIDES_APP_PASSWORD` a random one is generated and printed once.

## 3. Create the secrets

Create the `fides-secrets` Secret (see `kubernetes/fides-secrets.example.yaml`).
The `db-dsn` **must use the `fides_app` DSN printed above** (not `fides_user`):

```bash
kubectl -n fides create secret generic fides-secrets \
  --from-literal=db-dsn='host=fides-db port=5432 user=fides_app password=<app-pw> dbname=fides sslmode=disable' \
  --from-literal=postgres-password='<owner-pw>' \
  --from-literal=encryption-key='<32-random-bytes-base64>' \
  --from-literal=api-token='<random-token>' \
  --from-literal=portal-password='<admin-login-password>'
```

## 4. Configure the deployment

Set these on `fides-server` (already in `kubernetes/fides-deploy.yaml`; fill the
tenant/admin values):

| Env | Value |
|-----|-------|
| `FIDES_API_ORG_ID` | the tenant UUID from step 2 |
| `PORTAL_USERNAME` | admin login name (e.g. `admin`) |
| `PORTAL_PASSWORD` | from the `portal-password` secret |
| `FIDES_RLS_ENABLED` | `true` |
| `SECRETS_PROVIDER` | `aws` (per-tenant integration secrets) or `env` |
| `FIDES_VULN_FEEDS` | `off` (default), `download` or `import`: public vulnerability feeds, see below |
| `FIDES_EXPOSURE_MATCH_ENABLED` | `true` matches SBOM components against the imported OSV data and tracks what is running (default off; needs the feeds on) |
| `FIDES_EXPOSURE_MATCH_INTERVAL` | Go duration between matching runs (default `1h`) |
| `FIDES_CRA_CANDIDATES_ENABLED` | `true` records CRA triage candidates for KEV exposures in production (default off; needs exposure matching) |
| `FIDES_VULN_FEEDS_DIR` | directory read in `import` mode (required there) |
| `FIDES_VULN_FEEDS_INTERVAL` | Go duration between feed imports (default `24h`) |
| `FIDES_VULN_FEED_ECOSYSTEMS` | OSV ecosystems to import, comma separated (default none) |

Configure tenant webhook and ServiceNow endpoints as public HTTPS URLs that
`fides-server` can reach directly. These clients bypass HTTP proxies and reject
loopback, private, link-local, and unspecified addresses. Redirects are limited
to nine hops on the original HTTPS hostname and effective port (443 by default).

### Vulnerability feeds (optional)

Fides can load public feeds into global tables shared by every tenant:
CISA KEV (known exploited vulnerabilities), FIRST EPSS (exploit
probability) and, opt-in, OSV advisories. It only ever fetches whole public files; it never sends package
names, purls, CVE lists or any other tenant data. The feeds are off by default.

- `FIDES_VULN_FEEDS=download` fetches both files over HTTPS at start and then
  every `FIDES_VULN_FEEDS_INTERVAL`. It needs egress to `www.cisa.gov` and
  `epss.empiricalsecurity.com`.
- `FIDES_VULN_FEEDS=import` reads the same files from `FIDES_VULN_FEEDS_DIR`,
  for air-gapped installs. On a machine with internet access:

  ```bash
  curl -O https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  curl -L -o epss_scores-current.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  ```

  Copy both files, with those names, into `FIDES_VULN_FEEDS_DIR`, and replace
  them whenever you want newer data.

Each import is skipped when the feed revision is unchanged. A failed import
(unreachable URL, bad file) is logged and keeps the previous data.

#### OSV advisories

No OSV data is imported until you name the ecosystems:

```bash
FIDES_VULN_FEED_ECOSYSTEMS=Go,npm,PyPI,Maven,crates.io,RubyGems,NuGet,Packagist
```

List only the ones you need. Names are case-sensitive; unknown ones are logged
and skipped. `FIDES_VULN_FEEDS` must also be `download` or `import`.

- Each ecosystem is one public dump,
  `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`.
  `download` mode needs egress to `osv-vulnerabilities.storage.googleapis.com`.
- `import` mode reads `osv-<Ecosystem>.zip` from `FIDES_VULN_FEEDS_DIR`:

  ```bash
  curl -o osv-Go.zip https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip
  ```

- Each zip is written to the temporary directory while it is imported (set
  `TMPDIR` if the default is too small), and the database grows with every
  ecosystem you add.
- PyPI, Maven, RubyGems, NuGet and Packagist versions are matched only against
  the versions an advisory lists, as exact strings. Their version ranges are
  not evaluated.

## 5. Deploy & first login

```bash
kubectl apply -f kubernetes/fides-deploy.yaml
kubectl -n fides rollout status deploy/fides-server
```

On first boot the server applies its embedded migrations (as `fides_app`, which
the setup script granted the needed privileges). Then log in at the portal with
`PORTAL_USERNAME` / `PORTAL_PASSWORD`.

## 6. Verify

```bash
# app up + tenant-scoped read works
curl -s -c cj -X POST https://<host>/api/v1/auth/local-login \
  -H 'content-type: application/json' -d '{"username":"admin","password":"<pw>"}'
curl -sS -D - -b cj https://<host>/api/v1/flows  # first page of this org's flows
```

Paginated collection GETs still return a bare JSON array. The default is 100
items per page and the maximum is 500 (set with `?limit=N`). If more items
exist, the response includes a relative `Link` with `rel="next"`. Resolve that
link against the current request URL and send the same credentials only to the
same origin. Follow the link as supplied, including its filters and opaque
cursor, until there is no next link.

After upgrading, existing scripts that only read the JSON body receive the
first page of bounded collections. Update callers that need every item to
follow `Link` before switching to the new server. Browser clients on a separate
origin also need their CORS configuration to expose the `Link` response header.

RLS isolation is enforced at the database layer: with no `app.current_org` set a
query returns **zero rows** (fail-closed), and cross-tenant writes raise a
row-level-security violation.

## 7. Add users & more tenants

- **More admins/users:** create rows in `users` (org-scoped) or manage them in
  the portal Settings → Users tab.
- **Additional tenants:** insert another `organizations` row and run a separate
  `fides-server` (or tenant routing) with that `FIDES_API_ORG_ID`.

## Upgrading an existing install to RLS

If you already run Fides as a superuser DB role, run `scripts/setup-db.sh` (it
creates `fides_app` + applies the policies without disrupting the running app,
which still bypasses RLS as superuser), then switch `db-dsn` to the `fides_app`
DSN and set `FIDES_RLS_ENABLED=true`, and restart. Keep the old DSN handy to roll
back.
