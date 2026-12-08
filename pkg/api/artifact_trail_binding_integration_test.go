package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"fides/pkg/admission"
	"fides/pkg/auth"
)

// TestIntegrationArtifactTrailBinding: a digest bound to one trail cannot be
// re-reported into another (#570).
func TestIntegrationArtifactTrailBinding(t *testing.T) {
	f := newRouteAuthFixture(t)
	const route = "POST /api/v1/artifacts"
	writer := f.sessions[auth.RoleWriter]
	n := 0
	newTrail := func(t *testing.T) string {
		t.Helper()
		n++
		id := uuid.NewString()
		mustExec(t, f.pool, `INSERT INTO trails (id, flow_id, name) VALUES ($1, $2, $3)`, id, f.own["flow"], fmt.Sprintf("binding-%d", n))
		return id
	}
	body := func(sha, trail string) string {
		if trail == "" {
			return fmt.Sprintf(`{"sha256":%q,"name":"x","type":"docker"}`, sha)
		}
		return fmt.Sprintf(`{"sha256":%q,"trail_id":%q,"name":"x","type":"docker"}`, sha, trail)
	}
	stored := func(t *testing.T, sha string) string {
		t.Helper()
		var trail sql.NullString
		if err := f.pool.QueryRow(`SELECT trail_id FROM artifacts WHERE sha256 = $1`, sha).Scan(&trail); err != nil {
			t.Fatal(err)
		}
		return trail.String
	}
	wantStored := func(t *testing.T, sha, want string) {
		t.Helper()
		if got := stored(t, sha); got != want {
			t.Fatalf("stored trail = %q, want %q", got, want)
		}
	}
	unbound := func(t *testing.T) string {
		t.Helper()
		sha := randSHA256()
		mustExec(t, f.pool, `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES ($1, $2, NULL, 'x', 'docker')`, sha, f.own["org"])
		return sha
	}
	bound := "artifact is bound to trail "

	t.Run("1 first report binds", func(t *testing.T) {
		a, sha := newTrail(t), randSHA256()
		serveMutation(t, f.handler, route, body(sha, a), writer, http.StatusCreated, "")
		wantStored(t, sha, a)
	})

	t.Run("2 same trail stays idempotent", func(t *testing.T) {
		a, sha := newTrail(t), randSHA256()
		serveMutation(t, f.handler, route, body(sha, a), writer, http.StatusCreated, "")
		serveMutation(t, f.handler, route, body(sha, a), writer, http.StatusCreated, "")
		key := uuid.NewString()
		first := expectRecording(t, postRecording(f.handler, "/api/v1/artifacts", key, "application/json", strings.NewReader(body(sha, a)), writer), http.StatusCreated)
		replay := expectRecording(t, postRecording(f.handler, "/api/v1/artifacts", key, "application/json", strings.NewReader(body(sha, a)), writer), http.StatusCreated)
		if replay != first {
			t.Fatalf("replay body %q, want %q", replay, first)
		}
		wantStored(t, sha, a)
	})

	t.Run("3 other trail is refused and writes nothing", func(t *testing.T) {
		a, b, sha := newTrail(t), newTrail(t), randSHA256()
		serveMutation(t, f.handler, route, body(sha, a), writer, http.StatusCreated, "")
		f.denied(t, route, body(sha, b), writer, http.StatusConflict, bound+a)
		wantStored(t, sha, a)
	})

	t.Run("4 no trail keeps the binding", func(t *testing.T) {
		a, sha := newTrail(t), randSHA256()
		serveMutation(t, f.handler, route, body(sha, a), writer, http.StatusCreated, "")
		rec := serveMutation(t, f.handler, route, body(sha, ""), writer, http.StatusCreated, "")
		var resp struct {
			TrailID *string `json:"trail_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.TrailID == nil || *resp.TrailID != a {
			t.Errorf("response trail_id = %v, want %s", resp.TrailID, a)
		}
		wantStored(t, sha, a)
	})

	t.Run("5 unbound digest binds once", func(t *testing.T) {
		b, c, sha := newTrail(t), newTrail(t), unbound(t)
		serveMutation(t, f.handler, route, body(sha, b), writer, http.StatusCreated, "")
		wantStored(t, sha, b)
		f.denied(t, route, body(sha, c), writer, http.StatusConflict, bound+b)
		wantStored(t, sha, b)
	})

	t.Run("6 concurrent binds have one winner", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			b, c, sha := newTrail(t), newTrail(t), unbound(t)
			start := make(chan struct{})
			codes := map[string]int{}
			var mu sync.Mutex
			var wg sync.WaitGroup
			for _, trail := range []string{b, c} {
				wg.Add(1)
				go func(trail string) {
					defer wg.Done()
					<-start
					rec := postRecording(f.handler, "/api/v1/artifacts", "", "application/json", strings.NewReader(body(sha, trail)), writer)
					mu.Lock()
					codes[trail] = rec.Code
					mu.Unlock()
				}(trail)
			}
			close(start)
			wg.Wait()
			winner, loser := b, c
			if codes[c] == http.StatusCreated {
				winner, loser = c, b
			}
			if codes[winner] != http.StatusCreated || codes[loser] != http.StatusConflict {
				t.Fatalf("round %d: codes %v, want one 201 and one 409", i, codes)
			}
			wantStored(t, sha, winner)
		}
	})

	t.Run("7 another tenant's digest", func(t *testing.T) {
		a, sha := newTrail(t), randSHA256()
		mustExec(t, f.pool, `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES ($1, $2, $3, 'x', 'docker')`, sha, f.other["org"], f.other["trail"])
		f.denied(t, route, body(sha, a), writer, http.StatusConflict, "artifact could not be registered")
		wantStored(t, sha, f.other["trail"])
	})

	t.Run("8 a failing image cannot borrow a clean trail", func(t *testing.T) {
		a, b, sha := newTrail(t), newTrail(t), randSHA256()
		mustExec(t, f.pool, `INSERT INTO attestations (trail_id,name,type_name,payload,is_compliant) VALUES ($1,'t','junit','{}',$2)`, a, false)
		mustExec(t, f.pool, `INSERT INTO attestations (trail_id,name,type_name,payload,is_compliant) VALUES ($1,'t','junit','{}',$2)`, b, true)
		serveMutation(t, f.handler, route, body(sha, a), writer, http.StatusCreated, "")
		serveMutation(t, f.handler, route, body(sha, b), writer, http.StatusConflict, bound+a)
		status, err := admission.NewDBChecker(f.pool).CheckImage(context.Background(), uuid.MustParse(f.own["org"]), sha)
		if err != nil {
			t.Fatal(err)
		}
		if !status.Registered || status.Compliant {
			t.Fatalf("admission status = %+v, want registered and not compliant", status)
		}
	})
}
