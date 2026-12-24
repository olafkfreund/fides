package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"fides/pkg/db"
	"fides/pkg/events"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// The database is shared and osv_* and kev_entries are global, so every fixture
// uses its own advisory id, CVE id and package name.
type exposureFixture struct {
	t                                *testing.T
	ctx                              context.Context
	admin, app                       *sql.DB
	org, env                         uuid.UUID
	advisory, cve, pkg, envName, tag string
	clock                            time.Time
}

func newExposureFixture(t *testing.T) *exposureFixture {
	t.Helper()
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run exposure matching against PostgreSQL")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := db.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := db.ApplyRLS(ctx, admin); err != nil {
		t.Fatal(err)
	}
	tag := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	f := &exposureFixture{
		t: t, ctx: ctx, admin: admin, tag: tag,
		advisory: "GHSA-" + tag, cve: "CVE-2999-" + tag, pkg: "lodash-" + tag, envName: "prod-" + tag,
		clock: time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC),
	}

	user := "fides_exposure_" + tag
	role := pq.QuoteIdentifier(user)
	f.exec("CREATE ROLE " + role + " LOGIN PASSWORD 'test'")
	t.Cleanup(func() {
		f.exec("DROP OWNED BY " + role)
		f.exec("DROP ROLE " + role)
	})
	f.exec("GRANT USAGE ON SCHEMA public TO " + role)
	f.exec("GRANT SELECT ON organizations, environments, environment_snapshots, snapshot_artifacts, sbom_components, osv_advisories, osv_affected, kev_entries, vex_statements TO " + role)
	f.exec("GRANT SELECT, INSERT, UPDATE ON vuln_match_orgs TO " + role)
	f.exec("GRANT SELECT, INSERT, UPDATE ON vulnerability_findings, exposure_state TO " + role)
	f.exec("GRANT INSERT ON integration_events TO " + role)
	f.exec("GRANT SELECT, INSERT, UPDATE ON cra_candidates TO " + role)

	f.exec("GRANT SELECT, INSERT ON flows, trails, attestations TO " + role)
	f.app, err = sql.Open("postgres", withUserPassword(dsn, user, "test"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.app.Close() })

	f.org, f.env = f.newOrg()
	f.addAdvisory(f.advisory, f.pkg, "4.17.21")
	return f
}

func (f *exposureFixture) exec(q string, args ...any) {
	f.t.Helper()
	mustExec(f.t, f.admin, q, args...)
}

func (f *exposureFixture) newOrg() (org, env uuid.UUID) {
	org, env = uuid.New(), uuid.New()
	f.exec(`INSERT INTO organizations (id, name) VALUES ($1, $1::uuid::text)`, org)
	f.t.Cleanup(func() {
		f.exec(`DELETE FROM integration_events WHERE org_id = $1`, org)
		f.exec(`DELETE FROM organizations WHERE id = $1`, org)
	})
	f.exec(`INSERT INTO environments (id, org_id, name, type, tier) VALUES ($1,$2,$3,'k8s','production')`, env, org, f.envName)
	return org, env
}

func (f *exposureFixture) addAdvisory(id, pkg, fixed string) {
	f.exec(`INSERT INTO osv_advisories (id, ecosystem, aliases, severity, cvss, modified)
		VALUES ($1,'npm',$2,'HIGH',7.5,'2026-01-02T03:04:05Z') ON CONFLICT DO NOTHING`, id, pq.Array([]string{f.cve}))
	f.exec(`INSERT INTO osv_affected (advisory_id, ecosystem, package_name, ranges) VALUES ($1,'npm',$2,$3)`,
		id, pkg, `[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"`+fixed+`"}]}]`)
	f.t.Cleanup(func() {
		f.exec(`DELETE FROM osv_advisories WHERE id = $1`, id)
		f.exec(`DELETE FROM kev_entries WHERE cve_id = $1`, f.cve)
	})
}

func (f *exposureFixture) artifact(org uuid.UUID) string {
	sha := strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
	f.exec(`INSERT INTO artifacts (sha256, org_id, name, type) VALUES ($1,$2,'app','docker')`, sha, org)
	return sha
}

func (f *exposureFixture) component(org uuid.UUID, sha, name, purl string) {
	f.exec(`INSERT INTO sbom_components (org_id, artifact_sha256, name, version, purl) VALUES ($1,$2,$3,$4,$5)`,
		org, sha, name, purl[strings.LastIndex(purl, "@")+1:], purl)
}

// built is an artifact whose SBOM holds the fixture package at version.
func (f *exposureFixture) built(org uuid.UUID, version string) string {
	sha := f.artifact(org)
	f.component(org, sha, f.pkg, "pkg:npm/"+f.pkg+"@"+version)
	return sha
}

// snapshot reports what env runs now; "" is a digest Fides does not know.
func (f *exposureFixture) snapshot(env uuid.UUID, services map[string]string) {
	f.clock = f.clock.Add(time.Minute)
	id := uuid.New()
	f.exec(`INSERT INTO environment_snapshots (id, environment_id, created_at) VALUES ($1,$2,$3)`, id, env, f.clock)
	for service, sha := range services {
		f.exec(`INSERT INTO snapshot_artifacts (snapshot_id, artifact_sha256, service_name, runtime_digest, started_at)
			VALUES ($1, NULLIF($2,''), $3, 'sha256:runtime', $4)`, id, sha, service, f.clock)
	}
}

func (f *exposureFixture) match(org uuid.UUID) error {
	f.clock = f.clock.Add(time.Minute)
	return db.WithOrgScope(f.ctx, f.app, org.String(), func(tx *sql.Tx) error {
		return matchOrg(f.ctx, tx, org, f.clock)
	})
}

func (f *exposureFixture) run(org uuid.UUID) {
	f.t.Helper()
	if err := f.match(org); err != nil {
		f.t.Fatal(err)
	}
}

// strings returns one text column, so tests can compare whole results.
func (f *exposureFixture) strings(q string, args ...any) []string {
	f.t.Helper()
	rows, err := f.admin.QueryContext(f.ctx, q, args...)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// episodes lists org's rows as "service digest open|closed kev id".
func (f *exposureFixture) episodes(org uuid.UUID) []string {
	f.t.Helper()
	return f.strings(`SELECT concat_ws(' ', service_name, artifact_sha256,
		CASE WHEN closed_at IS NULL THEN 'open' ELSE 'closed' END, kev::text, id::text)
		FROM exposure_state WHERE org_id = $1 ORDER BY service_name, opened_at`, org)
}

func (f *exposureFixture) wantEpisodes(org uuid.UUID, prefixes ...string) []string {
	f.t.Helper()
	got := f.episodes(org)
	if len(got) != len(prefixes) {
		f.t.Fatalf("episodes = %q, want %q", got, prefixes)
	}
	for i, p := range prefixes {
		if !strings.HasPrefix(got[i], p) {
			f.t.Fatalf("episode %d = %q, want prefix %q", i, got[i], p)
		}
	}
	return got
}

// findings lists org's rows as "source status fixed".
func (f *exposureFixture) findings(org uuid.UUID) []string {
	f.t.Helper()
	return f.strings(`SELECT concat_ws(' ', source, status, fixed_version) FROM vulnerability_findings
		WHERE org_id = $1 ORDER BY 1`, org)
}

func (f *exposureFixture) wantFindings(org uuid.UUID, want ...string) {
	f.t.Helper()
	if got := f.findings(org); strings.Join(got, "|") != strings.Join(want, "|") {
		f.t.Fatalf("findings = %q, want %q", got, want)
	}
}

func (f *exposureFixture) wantEvents(org uuid.UUID, want ...string) {
	f.t.Helper()
	got := f.strings(`SELECT event_type FROM integration_events WHERE org_id = $1 ORDER BY created_at, event_type`, org)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		f.t.Fatalf("events = %q, want %q", got, want)
	}
}

// running deploys a vulnerable build as service "web" and returns its digest.
func (f *exposureFixture) running() string {
	sha := f.built(f.org, "4.17.20")
	f.snapshot(f.env, map[string]string{"web": sha})
	return sha
}

func TestIntegrationExposureOpens(t *testing.T) {
	f := newExposureFixture(t)
	sha := f.running()
	f.run(f.org)

	got := f.strings(`SELECT concat_ws(' ', vuln_id, package_name, installed_version, fixed_version, source, status,
		severity, advisory_revision, (attestation_id IS NULL)::text) FROM vulnerability_findings WHERE org_id = $1`, f.org)
	want := strings.Join([]string{f.advisory, f.pkg, "4.17.20 4.17.21 osv open HIGH 2026-01-02T03:04:05Z true"}, " ")
	if len(got) != 1 || got[0] != want {
		t.Fatalf("findings = %q, want %q", got, want)
	}
	f.wantEpisodes(f.org, "web "+sha+" open false")
	f.wantEvents(f.org, events.ExposureOpened)

	var p events.Exposure
	payload := f.strings(`SELECT payload::text FROM integration_events WHERE org_id = $1`, f.org)[0]
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		t.Fatal(err)
	}
	if p.EnvironmentID != f.env || p.EnvironmentName != f.envName || p.Tier != "production" || p.ServiceName != "web" ||
		p.VulnID != f.advisory || p.PackageName != f.pkg || p.ArtifactSHA256 != sha || p.KEV || p.OpenedAt.IsZero() || p.ClosedAt != nil ||
		p.ExposureID == uuid.Nil || !p.At.Equal(p.OpenedAt) {
		t.Fatalf("payload = %s", payload)
	}
}

func TestIntegrationExposureIdempotent(t *testing.T) {
	f := newExposureFixture(t)
	f.running()
	f.run(f.org)
	first := f.episodes(f.org)
	f.run(f.org)
	f.wantFindings(f.org, "osv open 4.17.21")
	f.wantEpisodes(f.org, first...)
	f.wantEvents(f.org, events.ExposureOpened)
}

func TestIntegrationExposureRebuildKeepsEpisode(t *testing.T) {
	f := newExposureFixture(t)
	f.running()
	f.run(f.org)
	before := f.episodes(f.org)
	sha := f.built(f.org, "4.17.20")
	f.snapshot(f.env, map[string]string{"web": sha})
	f.run(f.org)
	after := f.wantEpisodes(f.org, "web "+sha+" open")
	if len(before) != 1 || strings.Fields(before[0])[4] != strings.Fields(after[0])[4] {
		t.Fatalf("episode changed: %q -> %q", before, after)
	}
	f.wantEvents(f.org, events.ExposureOpened)
}

func TestIntegrationExposureCloses(t *testing.T) {
	for _, tc := range []string{"service dropped", "fixed rebuild"} {
		t.Run(tc, func(t *testing.T) {
			f := newExposureFixture(t)
			sha := f.running()
			f.run(f.org)
			next := map[string]string{}
			if tc == "fixed rebuild" {
				next["web"] = f.built(f.org, "4.17.21")
			}
			f.snapshot(f.env, next)
			f.run(f.org)
			f.run(f.org)
			f.wantEpisodes(f.org, "web "+sha+" closed")
			f.wantEvents(f.org, events.ExposureOpened, events.ExposureClosed)
			var p events.Exposure
			payload := f.strings(`SELECT payload::text FROM integration_events WHERE org_id = $1 AND event_type = $2`, f.org, events.ExposureClosed)[0]
			if err := json.Unmarshal([]byte(payload), &p); err != nil || p.ClosedAt == nil || p.EnvironmentName != f.envName {
				t.Fatalf("payload = %s, %v", payload, err)
			}
		})
	}
}

// Passes against a stub: proved by removing the held guard.
func TestIntegrationExposureUnevaluatedHolds(t *testing.T) {
	f := newExposureFixture(t)
	sha := f.running()
	f.run(f.org)
	open := f.episodes(f.org)
	for _, next := range []string{f.artifact(f.org), ""} {
		f.snapshot(f.env, map[string]string{"web": next})
		f.run(f.org)
		if got := f.episodes(f.org); strings.Join(got, "|") != strings.Join(open, "|") {
			t.Fatalf("digest %q: episodes = %q, want %q (first digest %s)", next, got, open, sha)
		}
		if n := len(f.strings(`SELECT event_type FROM integration_events WHERE org_id = $1 AND event_type <> $2`, f.org, events.ExposureOpened)); n != 0 {
			t.Fatalf("digest %q: %d unexpected events", next, n)
		}
	}
}

func TestIntegrationExposureLateDeploy(t *testing.T) {
	f := newExposureFixture(t)
	sha := f.built(f.org, "4.17.20")
	f.run(f.org)
	f.wantFindings(f.org, "osv open 4.17.21")
	f.wantEvents(f.org)
	f.snapshot(f.env, map[string]string{"web": sha})
	f.run(f.org)
	f.wantEpisodes(f.org, "web "+sha+" open")
	f.wantEvents(f.org, events.ExposureOpened)
}

func TestIntegrationExposureKEVAddedLater(t *testing.T) {
	f := newExposureFixture(t)
	sha := f.running()
	f.run(f.org)
	f.exec(`INSERT INTO kev_entries (cve_id) VALUES ($1)`, f.cve)
	f.run(f.org)
	f.run(f.org)
	f.wantEpisodes(f.org, "web "+sha+" open true")
	f.wantEvents(f.org, events.ExposureOpened, events.ExposureKEVListed)
	// Delisting never clears the flag.
	f.exec(`DELETE FROM kev_entries WHERE cve_id = $1`, f.cve)
	f.run(f.org)
	f.wantEpisodes(f.org, "web "+sha+" open true")
	f.wantEvents(f.org, events.ExposureOpened, events.ExposureKEVListed)
}

// Passes against a stub: the artifact only ran in an older snapshot.
func TestIntegrationExposureStoppedArtifactNoEvent(t *testing.T) {
	f := newExposureFixture(t)
	f.running()
	f.snapshot(f.env, map[string]string{"web": f.built(f.org, "4.17.21")})
	f.run(f.org)
	f.wantEpisodes(f.org)
	f.wantEvents(f.org)
}

func TestIntegrationExposureScannerOnlyOrg(t *testing.T) {
	f := newExposureFixture(t)
	sha := f.artifact(f.org)
	f.exec(`INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id, package_name, package_purl, source)
		VALUES ($1,$2,$3,'openssl','pkg:deb/debian/openssl@1.0','grype')`, f.org, sha, f.cve)
	f.snapshot(f.env, map[string]string{"web": sha})
	if err := sweepExposure(f.ctx, f.app, f.clock.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.wantEpisodes(f.org, "web "+sha+" open")
	f.wantEvents(f.org, events.ExposureOpened)
}

func TestIntegrationExposureFindings(t *testing.T) {
	f := newExposureFixture(t)
	f.addAdvisory(f.advisory, f.pkg, "5.0.0") // second affected row: the lowest fix wins
	gone := f.built(f.org, "4.17.20")
	other := f.artifact(f.org)
	f.component(f.org, other, f.pkg+"-w", "pkg:npm/"+f.pkg+"-w@1.0.0")
	f.addAdvisory(f.advisory+"-w", f.pkg+"-w", "2.0.0")
	// A scan attestation whose type is named osv is not the job's to resolve.
	att := uuid.New()
	f.exec(`INSERT INTO attestations (id, artifact_sha256, name, type_name, payload) VALUES ($1,$2,'scan','osv','{}')`, att, other)
	f.exec(`INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id, fixed_version, source, attestation_id, last_seen_at)
		VALUES ($1,$2,$3,'scan','osv',$4,'2000-01-01')`, f.org, other, f.cve, att)

	f.run(f.org)
	f.wantFindings(f.org, "osv open 2.0.0", "osv open 4.17.21", "osv open scan")

	f.exec(`UPDATE osv_advisories SET withdrawn = now() WHERE id = $1`, f.advisory+"-w")
	f.exec(`DELETE FROM sbom_components WHERE org_id = $1 AND artifact_sha256 = $2`, f.org, gone)
	f.run(f.org)
	f.wantFindings(f.org, "osv open scan", "osv resolved 4.17.21", "osv withdrawn 2.0.0")
}

func TestIntegrationExposureUnsupported(t *testing.T) {
	f := newExposureFixture(t)
	purl := "pkg:deb/debian/" + f.pkg + "@1.0"
	f.component(f.org, f.artifact(f.org), f.pkg, purl)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	f.run(f.org)
	f.wantFindings(f.org)
	if out := buf.String(); !strings.Contains(out, f.org.String()) || !strings.Contains(out, "1 components") || strings.Contains(out, f.pkg) {
		t.Fatalf("log = %q", out)
	}
}

func TestIntegrationExposureTenantIsolation(t *testing.T) {
	f := newExposureFixture(t)
	orgB, envB := f.newOrg()
	shaA := f.running()
	shaB := f.built(orgB, "4.17.20")
	f.snapshot(envB, map[string]string{"web": shaB})
	f.run(f.org)
	f.run(orgB)
	rows := func() string {
		return strings.Join(f.strings(`SELECT concat_ws(' ', status, artifact_sha256, last_seen_at::text)
			FROM vulnerability_findings WHERE org_id = $1`, f.org), "|") + strings.Join(f.episodes(f.org), "|")
	}
	before := rows()
	f.wantEpisodes(f.org, "web "+shaA+" open")
	f.wantEpisodes(orgB, "web "+shaB+" open")

	f.snapshot(envB, nil)
	f.run(orgB)
	f.wantEpisodes(orgB, "web "+shaB+" closed")
	if after := rows(); after != before {
		t.Fatalf("tenant A changed: %q -> %q", before, after)
	}
	f.wantEvents(f.org, events.ExposureOpened)
}

func TestIntegrationExposureLock(t *testing.T) {
	f := newExposureFixture(t)
	f.running()
	holder, err := f.admin.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.ExecContext(f.ctx, `SELECT pg_advisory_xact_lock(hashtext('fides-exposure-' || $1::text))`, f.org.String()); err != nil {
		t.Fatal(err)
	}
	f.run(f.org)
	f.wantFindings(f.org)
	f.wantEpisodes(f.org)
	f.wantEvents(f.org)
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}

	f.clock = f.clock.Add(time.Minute)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = db.WithOrgScope(f.ctx, f.app, f.org.String(), func(tx *sql.Tx) error {
				return matchOrg(f.ctx, tx, f.org, f.clock)
			})
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	f.wantEpisodes(f.org, "web ")
	f.wantEvents(f.org, events.ExposureOpened)
}

func TestIntegrationExposureVEX(t *testing.T) {
	f := newExposureFixture(t)
	sha := f.running()
	notAffected := `INSERT INTO vex_statements (org_id, cve_id, status) VALUES ($1,$2,'not_affected')`
	f.exec(notAffected, f.org, f.cve)
	f.run(f.org)
	f.wantFindings(f.org, "osv open 4.17.21")
	f.wantEpisodes(f.org)
	f.wantEvents(f.org)

	f.exec(`DELETE FROM vex_statements WHERE org_id = $1`, f.org)
	f.run(f.org)
	f.wantEpisodes(f.org, "web "+sha+" open")
	f.exec(notAffected, f.org, f.cve)
	f.run(f.org)
	f.wantEpisodes(f.org, "web "+sha+" closed")
	f.wantEvents(f.org, events.ExposureOpened, events.ExposureClosed)
}

// With FIDES_RLS_ENABLED=false, ingest writes carry no tenant scope, and the
// register trigger must not fail them. A scoped session stays confined.
func TestIntegrationExposureRegistryScope(t *testing.T) {
	f := newExposureFixture(t)
	orgB, _ := f.newOrg()
	const register = `INSERT INTO vuln_match_orgs (org_id) VALUES ($1) ON CONFLICT DO NOTHING`
	if _, err := f.app.ExecContext(f.ctx, register, f.org); err != nil {
		t.Fatalf("unscoped register: %v", err)
	}
	err := db.WithOrgScope(f.ctx, f.app, f.org.String(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(f.ctx, register, orgB)
		return err
	})
	if err == nil {
		t.Fatal("tenant A registered tenant B")
	}
}

func TestExposureMatchRecordsRunIntegration(t *testing.T) {
	f := newExposureFixture(t)
	other, _ := f.newOrg()
	f.built(f.org, "4.17.20")
	f.built(other, "4.17.20")
	ran := func(org uuid.UUID) []string {
		return f.strings(`SELECT COALESCE(last_matched_at::text, 'never') FROM vuln_match_orgs WHERE org_id = $1`, org)
	}
	if got := ran(f.org); len(got) != 1 || got[0] != "never" {
		t.Fatalf("before the job: %q", got)
	}
	f.run(f.org)
	if got := ran(f.org); len(got) != 1 || got[0] == "never" {
		t.Fatalf("after the job: %q", got)
	}
	if got := ran(other); len(got) != 1 || got[0] != "never" {
		t.Fatalf("other org: %q", got)
	}
}
