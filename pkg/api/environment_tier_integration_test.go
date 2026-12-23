package api

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/lib/pq"

	"fides/pkg/auth"
)

// TestIntegrationEnvironmentTier covers the environment lifecycle tier
// (#586): set on create, kept on re-registration, changed and cleared by
// PATCH, validated, shown in get and list, and enforced by the database.
func TestIntegrationEnvironmentTier(t *testing.T) {
	f := newRouteAuthFixture(t)
	admin, writer, viewer := f.sessions[auth.RoleAdmin], f.sessions[auth.RoleWriter], f.sessions[auth.RoleViewer]
	const envs = "/api/v1/environments"

	decode := func(t *testing.T, body []byte) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		return m
	}
	// wantTier fails unless the key is present and is a JSON string equal to want.
	wantTier := func(t *testing.T, m map[string]any, want string) {
		t.Helper()
		got, ok := m["tier"].(string)
		if !ok || got != want {
			t.Fatalf("tier = %#v (present as string: %v), want %q in %v", m["tier"], ok, want, m)
		}
	}
	create := func(t *testing.T, body string) string {
		t.Helper()
		m := decode(t, serveMutation(t, f.handler, "POST "+envs, body, admin, 201, "").Body.Bytes())
		id, _ := m["id"].(string)
		if id == "" {
			t.Fatalf("create %s returned no id: %v", body, m)
		}
		return id
	}
	get := func(t *testing.T, id string) map[string]any {
		t.Helper()
		return decode(t, serveMutation(t, f.handler, "GET "+envs+"/"+id, "", viewer, 200, "").Body.Bytes())
	}
	patch := func(t *testing.T, id, body string, status int) map[string]any {
		t.Helper()
		rec := serveMutation(t, f.handler, "PATCH "+envs+"/"+id, body, admin, status, "")
		if status != 200 {
			return nil
		}
		return decode(t, rec.Body.Bytes())
	}

	t.Run("create with tier", func(t *testing.T) {
		m := decode(t, serveMutation(t, f.handler, "POST "+envs, `{"name":"tier-c1","type":"k8s","tier":"production"}`, admin, 201, "").Body.Bytes())
		wantTier(t, m, "production")
		wantTier(t, get(t, m["id"].(string)), "production")
	})

	t.Run("re-registration keeps the tier", func(t *testing.T) {
		id := create(t, `{"name":"tier-c2","type":"k8s","tier":"staging"}`)
		for _, body := range []string{
			`{"name":"tier-c2","type":"k8s"}`,
			`{"name":"tier-c2","type":"k8s","tier":""}`,
			`{"name":"tier-c2","type":"k8s","tier":null}`,
		} {
			m := decode(t, serveMutation(t, f.handler, "POST "+envs, body, admin, 201, "").Body.Bytes())
			wantTier(t, m, "staging")
			wantTier(t, get(t, id), "staging")
		}
		wantTier(t, decode(t, serveMutation(t, f.handler, "POST "+envs, `{"name":"tier-c2","type":"k8s","tier":"dev"}`, admin, 201, "").Body.Bytes()), "dev")
		wantTier(t, get(t, id), "dev")
	})

	t.Run("new environment without tier is unset", func(t *testing.T) {
		wantTier(t, get(t, create(t, `{"name":"tier-c3","type":"k8s"}`)), "")
	})

	t.Run("patch sets, keeps and clears", func(t *testing.T) {
		id := create(t, `{"name":"tier-c4","type":"k8s"}`)
		for _, step := range []struct{ body, want string }{
			{`{"tier":"staging"}`, "staging"},
			{`{"tier":"dev"}`, "dev"},
			{`{"name":"tier-c4b"}`, "dev"},
			{`{"tier":null}`, "dev"},
			{`{"tier":""}`, ""},
		} {
			wantTier(t, patch(t, id, step.body, 200), step.want)
			wantTier(t, get(t, id), step.want)
		}
	})

	t.Run("invalid tier is rejected and changes nothing", func(t *testing.T) {
		id := create(t, `{"name":"tier-c5","type":"k8s","tier":"production"}`)
		for _, bad := range []string{"Production", "prod", "development"} {
			rec := serveMutation(t, f.handler, "POST "+envs, `{"name":"tier-c5-new","type":"k8s","tier":"`+bad+`"}`, admin, 400, "")
			if !strings.Contains(rec.Body.String(), "invalid tier") {
				t.Errorf("POST %q: body %q lacks 'invalid tier'", bad, rec.Body)
			}
			rec = serveMutation(t, f.handler, "PATCH "+envs+"/"+id, `{"tier":"`+bad+`"}`, admin, 400, "")
			if !strings.Contains(rec.Body.String(), "invalid tier") {
				t.Errorf("PATCH %q: body %q lacks 'invalid tier'", bad, rec.Body)
			}
		}
		serveMutation(t, f.handler, "POST "+envs, `{"name":"tier-c5-new","type":"k8s","tier":true}`, admin, 400, "")
		serveMutation(t, f.handler, "PATCH "+envs+"/"+id, `{"tier":true}`, admin, 400, "")
		wantTier(t, get(t, id), "production")
		var n int
		if err := f.pool.QueryRow(`SELECT count(*) FROM environments WHERE name = 'tier-c5-new'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("rejected create stored %d rows (err %v)", n, err)
		}
	})

	t.Run("writer cannot set the tier", func(t *testing.T) {
		id := create(t, `{"name":"tier-c6","type":"k8s","tier":"production"}`)
		serveMutation(t, f.handler, "PATCH "+envs+"/"+id, `{"tier":"dev"}`, writer, 403, "")
		wantTier(t, get(t, id), "production")
	})

	t.Run("list shows the tier", func(t *testing.T) {
		create(t, `{"name":"tier-c7","type":"k8s","tier":"production"}`)
		var items []map[string]any
		body := serveMutation(t, f.handler, "GET "+envs+"?name=tier-c7", "", viewer, 200, "").Body.Bytes()
		if err := json.Unmarshal(body, &items); err != nil || len(items) != 1 {
			t.Fatalf("list = %s (err %v), want one item", body, err)
		}
		wantTier(t, items[0], "production")
	})

	t.Run("database rejects an unknown tier", func(t *testing.T) {
		id := create(t, `{"name":"tier-c8","type":"k8s"}`)
		_, err := f.pool.Exec(`UPDATE environments SET tier = 'prod' WHERE id = $1`, id)
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || pqErr.Code != "23514" {
			t.Fatalf("direct update with tier 'prod': err = %v, want SQLSTATE 23514", err)
		}
	})
}
