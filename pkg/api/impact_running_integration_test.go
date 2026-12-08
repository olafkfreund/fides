package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"fides/pkg/auth"
	"fides/pkg/db"
)

// TestIntegrationImpactRunningState checks that impact and the CRA incident
// report count an artifact as running only when it is in the environment's
// latest snapshot and the environment is not archived (#579).
func TestIntegrationImpactRunningState(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run the impact running-state integration test")
	}
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	if err := db.Migrate(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	s := &Server{DB: pool}
	t0 := time.Now().UTC().Truncate(time.Second)
	at := func(h int) time.Time { return t0.Add(-time.Duration(h) * time.Hour) }
	newSHA := func() string { return strings.ReplaceAll(uuid.NewString(), "-", "") }

	type saRow struct {
		sha    *string
		digest string
	}
	newOrg := func(t *testing.T) uuid.UUID {
		org := uuid.New()
		mustExec(t, pool, `INSERT INTO organizations (id,name) VALUES ($1,$2)`, org, "rs-"+org.String()[:8])
		t.Cleanup(func() { pool.Exec(`DELETE FROM organizations WHERE id=$1`, org) })
		return org
	}
	// newArtifact registers sha in org on a fresh flow/trail.
	newArtifact := func(t *testing.T, org uuid.UUID, sha, name string) uuid.UUID {
		flow, trail := uuid.New(), uuid.New()
		mustExec(t, pool, `INSERT INTO flows (id,org_id,name,description) VALUES ($1,$2,$3,'')`, flow, org, "f-"+flow.String()[:8])
		mustExec(t, pool, `INSERT INTO trails (id,flow_id,name,git_commit) VALUES ($1,$2,'t','abc')`, trail, flow)
		mustExec(t, pool, `INSERT INTO artifacts (sha256,org_id,trail_id,name,type) VALUES ($1,$2,$3,$4,'docker')`, sha, org, trail, name)
		return trail
	}
	// vuln records one scan finding of cve on sha for org (one attestation each).
	vuln := func(t *testing.T, org, trail uuid.UUID, sha, cve string) {
		att := uuid.New()
		mustExec(t, pool, `INSERT INTO attestations (id,trail_id,artifact_sha256,name,type_name,payload) VALUES ($1,$2,$3,'scan','trivy','{}')`, att, trail, sha)
		mustExec(t, pool, `INSERT INTO artifact_vulnerabilities (org_id,artifact_sha256,attestation_id,cve_id,severity,source)
			VALUES ($1,$2,$3,$4,'CRITICAL','trivy')`, org, sha, att, cve)
	}
	newEnv := func(t *testing.T, org uuid.UUID, name string) uuid.UUID {
		id := uuid.New()
		mustExec(t, pool, `INSERT INTO environments (id,org_id,name,type) VALUES ($1,$2,$3,'k8s')`, id, org, name)
		return id
	}
	snap := func(t *testing.T, env uuid.UUID, when time.Time, rows ...saRow) {
		id := uuid.New()
		mustExec(t, pool, `INSERT INTO environment_snapshots (id,environment_id,created_at) VALUES ($1,$2,$3)`, id, env, when)
		for _, r := range rows {
			mustExec(t, pool, `INSERT INTO snapshot_artifacts (id,snapshot_id,artifact_sha256,service_name,runtime_digest,started_at)
				VALUES ($1,$2,$3,'app',$4,$5)`, uuid.New(), id, r.sha, r.digest, when)
		}
	}
	running := func(sha string) saRow { return saRow{sha: &sha, digest: "sha256:" + sha} }
	unregistered := func(digest string) saRow { return saRow{digest: digest} }
	other := func() saRow { return unregistered("sha256:other-" + newSHA()) }

	type envOut struct {
		Environment string    `json:"environment"`
		Since       time.Time `json:"since"`
		SnapshotAt  time.Time `json:"snapshot_at"`
	}
	type artOut struct {
		SHA          string          `json:"artifact_sha256"`
		Name         string          `json:"artifact_name"`
		Environments []envOut        `json:"environments"`
		RawEnvs      json.RawMessage `json:"-"`
	}
	type impactOut struct {
		Affected int      `json:"affected_artifact_count"`
		Deployed int      `json:"deployed_artifact_count"`
		Arts     []artOut `json:"affected_artifacts"`
	}
	get := func(t *testing.T, org uuid.UUID, url string, h func(http.ResponseWriter, *http.Request)) []byte {
		t.Helper()
		ctx := auth.WithPrincipal(context.Background(), &auth.Principal{OrgID: org, Role: auth.RoleAdmin, Kind: "session"})
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, url, nil).WithContext(ctx))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", url, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}
	getImpact := func(t *testing.T, org uuid.UUID, cve string) impactOut {
		t.Helper()
		body := get(t, org, "/api/v1/impact?cve="+cve, s.handleImpact)
		var out impactOut
		var raw struct {
			Arts []struct {
				Envs json.RawMessage `json:"environments"`
			} `json:"affected_artifacts"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode impact: %v", err)
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatalf("decode impact raw: %v", err)
		}
		for i := range out.Arts {
			out.Arts[i].RawEnvs = raw.Arts[i].Envs
		}
		return out
	}
	// craEnvs returns the CVE's raw environments JSON from the CRA report, failing
	// if the CVE is not reportable.
	craEnvs := func(t *testing.T, org uuid.UUID, cve string) string {
		t.Helper()
		var out struct {
			Reportable []struct {
				CVE  string          `json:"cve"`
				Envs json.RawMessage `json:"environments"`
			} `json:"reportable"`
		}
		if err := json.Unmarshal(get(t, org, "/api/v1/reports/cra-incidents?hours=1", s.handleCRAIncidents), &out); err != nil {
			t.Fatalf("decode cra: %v", err)
		}
		for _, r := range out.Reportable {
			if r.CVE == cve {
				return string(r.Envs)
			}
		}
		t.Fatalf("cra: %s not reportable", cve)
		return ""
	}
	// oneArtifact returns the artifact with this sha, failing if it is
	// missing.
	oneArtifact := func(t *testing.T, got impactOut, sha string) artOut {
		t.Helper()
		for _, a := range got.Arts {
			if a.SHA == sha {
				return a
			}
		}
		t.Fatalf("impact: artifact %s missing from %+v", sha, got)
		return artOut{}
	}
	// wantCleared asserts the artifact and CVE stay listed with an empty
	// environments list in both reports.
	wantCleared := func(t *testing.T, org uuid.UUID, sha, cve string) {
		t.Helper()
		got := getImpact(t, org, cve)
		a := oneArtifact(t, got, sha)
		if string(a.RawEnvs) != "[]" || got.Deployed != 0 {
			t.Errorf("impact environments = %s deployed = %d, want [] and 0", a.RawEnvs, got.Deployed)
		}
		if e := craEnvs(t, org, cve); e != "[]" {
			t.Errorf("cra environments = %s, want []", e)
		}
	}
	// wantEnvs asserts exactly the given environments, each once, in both reports.
	wantEnvs := func(t *testing.T, org uuid.UUID, sha, cve string, names ...string) artOut {
		t.Helper()
		a := oneArtifact(t, getImpact(t, org, cve), sha)
		var got []string
		for _, e := range a.Environments {
			got = append(got, e.Environment)
		}
		if strings.Join(got, ",") != strings.Join(names, ",") {
			t.Errorf("impact environments = %v, want %v", got, names)
		}
		want, _ := json.Marshal(names)
		if e := craEnvs(t, org, cve); e != string(want) {
			t.Errorf("cra environments = %s, want %s", e, want)
		}
		return a
	}
	setup := func(t *testing.T) (org uuid.UUID, trail uuid.UUID, sha, cve string) {
		org, sha, cve = newOrg(t), newSHA(), "CVE-2099-"+newSHA()[:6]
		trail = newArtifact(t, org, sha, "app")
		vuln(t, org, trail, sha, cve)
		return
	}

	t.Run("1 present then absent", func(t *testing.T) {
		org, _, sha, cve := setup(t)
		env := newEnv(t, org, "prod")
		snap(t, env, at(2), running(sha))
		snap(t, env, at(1), other())
		wantCleared(t, org, sha, cve)
	})

	t.Run("2 unregistered, present, absent, present", func(t *testing.T) {
		org, _, sha, cve := setup(t)
		env := newEnv(t, org, "prod")
		snap(t, env, at(4), unregistered("sha256:"+sha))
		snap(t, env, at(3), running(sha))
		snap(t, env, at(2), other())
		snap(t, env, at(1), running(sha))
		a := wantEnvs(t, org, sha, cve, "prod")
		if len(a.Environments) == 1 {
			if e := a.Environments[0]; !e.Since.Equal(at(4)) || !e.SnapshotAt.Equal(at(1)) {
				t.Errorf("since = %v snapshot_at = %v, want %v and %v", e.Since, e.SnapshotAt, at(4), at(1))
			}
		}
	})

	t.Run("3 empty latest snapshot", func(t *testing.T) {
		org, _, sha, cve := setup(t)
		env := newEnv(t, org, "prod")
		snap(t, env, at(2), running(sha))
		snap(t, env, at(1))
		wantCleared(t, org, sha, cve)
	})

	t.Run("4 two environments", func(t *testing.T) {
		org, _, sha, cve := setup(t)
		a, b := newEnv(t, org, "a"), newEnv(t, org, "b")
		snap(t, a, at(2), running(sha))
		snap(t, a, at(1), running(sha))
		snap(t, b, at(2), running(sha))
		snap(t, b, at(1), other())
		got := wantEnvs(t, org, sha, cve, "a")
		if len(got.Environments) == 1 && !got.Environments[0].SnapshotAt.Equal(at(1)) {
			t.Errorf("snapshot_at = %v, want %v", got.Environments[0].SnapshotAt, at(1))
		}
	})

	t.Run("5 archived environment", func(t *testing.T) {
		org, _, sha, cve := setup(t)
		env := newEnv(t, org, "prod")
		snap(t, env, at(1), running(sha))
		mustExec(t, pool, `UPDATE environments SET archived = true WHERE id = $1`, env)
		wantCleared(t, org, sha, cve)
	})

	t.Run("6 duplicate scans", func(t *testing.T) {
		org, trail, sha, cve := setup(t)
		vuln(t, org, trail, sha, cve)
		env := newEnv(t, org, "prod")
		snap(t, env, at(1), running(sha))
		wantEnvs(t, org, sha, cve, "prod")
	})

	t.Run("7 foreign tenant environment", func(t *testing.T) {
		org, _, sha, cve := setup(t)
		orgB := newOrg(t)
		envB := newEnv(t, orgB, "other")
		snap(t, envB, at(1), running(sha))
		wantCleared(t, org, sha, cve)
	})

	t.Run("8 foreign artifact owner", func(t *testing.T) {
		org, orgB, sha, cve := newOrg(t), newOrg(t), newSHA(), "CVE-2099-"+newSHA()[:6]
		newArtifact(t, orgB, sha, "foreign")
		mustExec(t, pool, `INSERT INTO artifact_vulnerabilities (org_id,artifact_sha256,cve_id,severity,source)
			VALUES ($1,$2,$3,'CRITICAL','trivy')`, org, sha, cve)
		env := newEnv(t, org, "prod")
		snap(t, env, at(1), running(sha))
		got := getImpact(t, org, cve)
		if got.Affected != 0 {
			t.Errorf("affected_artifact_count = %d, want 0 (artifact owned by another org)", got.Affected)
		}
		for _, a := range got.Arts {
			if a.Name == "foreign" {
				t.Errorf("impact shows another org's artifact name: %+v", a)
			}
		}
	})
}
