package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"fides/pkg/auth"

	"github.com/google/uuid"
)

// #573: an Admin credential presented by fides-mcp acts as Writer.
func TestIntegrationMCPClientCapsAdmin(t *testing.T) {
	f := newRouteAuthFixture(t)
	mustExec(t, f.pool, `UPDATE service_accounts SET role='Admin' WHERE id=$1`, f.own["account"])
	rec := serveMutation(t, f.handler, "POST /api/v1/tenant/service-accounts/"+f.own["account"]+"/keys", "",
		f.sessions[auth.RoleAdmin], http.StatusCreated, "")
	var key struct {
		Token  string `json:"api_key"`
		Prefix string `json:"prefix"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &key); err != nil || key.Token == "" || key.Prefix == "" {
		t.Fatalf("key issuance did not return a usable key: %v", err)
	}
	marked := func(credential routeCredential) routeCredential {
		return func(r *http.Request) {
			credential(r)
			r.Header.Set("X-Fides-Client", "fides-mcp")
		}
	}
	adminKey := routeBearer(key.Token)
	flowBody := func() string { return fmt.Sprintf(`{"name":"mcp-cap-%s"}`, uuid.NewString()) }

	t.Run("marked admin key cannot create a flow", func(t *testing.T) {
		// Auth stamps the key's last_used_at even on a 403; require that stamp and nothing else.
		mustExec(t, f.pool, `UPDATE service_account_keys SET last_used_at=NULL WHERE prefix=$1`, key.Prefix)
		keyState := func() string {
			var state string
			if err := f.pool.QueryRow(`SELECT jsonb_agg(CASE WHEN k.prefix=$1 THEN to_jsonb(k)-'last_used_at'
				ELSE to_jsonb(k) || jsonb_build_object('xmin',k.xmin::text) END ORDER BY k.id)
				FROM service_account_keys k`, key.Prefix).Scan(&state); err != nil {
				t.Fatal(err)
			}
			return state
		}
		keysBefore := keyState()
		before := f.snapshot(t)
		serveMutation(t, f.handler, "POST /api/v1/flows", flowBody(), marked(adminKey), http.StatusForbidden, "forbidden")
		if changed := changedRouteTables(before, f.snapshot(t)); len(changed) != 1 || changed[0] != "service_account_keys" {
			t.Errorf("capped denial should only record key usage, changed %v", changed)
		}
		if keyState() != keysBefore {
			t.Error("capped denial changed key state beyond the authenticated key's usage timestamp")
		}
	})
	t.Run("unmarked admin key still creates a flow", func(t *testing.T) {
		serveMutation(t, f.handler, "POST /api/v1/flows", flowBody(), adminKey, http.StatusCreated, "")
	})
	t.Run("marked static token cannot create a flow", func(t *testing.T) {
		f.denied(t, "POST /api/v1/flows", flowBody(), marked(routeBearer(fixtureBearer)), http.StatusForbidden, "forbidden")
	})
	t.Run("marked admin key still writes as Writer", func(t *testing.T) {
		body := fmt.Sprintf(`{"flow_id":%q,"name":"mcp-cap-%s"}`, f.own["flow"], uuid.NewString())
		serveMutation(t, f.handler, "POST /api/v1/trails", body, marked(adminKey), http.StatusCreated, "")
	})
}
