package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"fides/pkg/auth"
)

// #573: requests marked by fides-mcp never act as Admin and never delegate.
func TestServeAuthenticatedCapsMCPClient(t *testing.T) {
	s := &Server{} // DB == nil, so no RLS connection is pinned.
	for _, tc := range []struct {
		name         string
		in           auth.Principal
		marked       bool
		path         string
		wantRole     string
		wantDelegate bool
	}{
		{"marked admin", auth.Principal{Role: auth.RoleAdmin, Kind: "service", MayDelegateApprovals: true}, true, "/api/v1/flows", auth.RoleWriter, false},
		{"marked writer", auth.Principal{Role: auth.RoleWriter, Kind: "service", MayDelegateApprovals: true}, true, "/api/v1/flows", auth.RoleWriter, false},
		{"unmarked admin", auth.Principal{Role: auth.RoleAdmin, Kind: "service", MayDelegateApprovals: true}, false, "/api/v1/flows", auth.RoleAdmin, true},
		{"marked read-only viewer", auth.Principal{Role: auth.RoleViewer, Kind: "service", ReadOnly: true}, true, "/api/v1/flows", auth.RoleViewer, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			original := in
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.marked {
				req.Header.Set("X-Fides-Client", "fides-mcp")
			}
			var got *auth.Principal
			rec := httptest.NewRecorder()
			s.serveAuthenticated(rec, req, &in, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got, _ = auth.FromContext(r.Context())
			}))
			if got == nil {
				t.Fatalf("handler not reached: HTTP %d %s", rec.Code, rec.Body.String())
			}
			if got.Role != tc.wantRole || got.MayDelegateApprovals != tc.wantDelegate || got.ReadOnly != tc.in.ReadOnly {
				t.Errorf("effective principal = %+v, want role %s, delegate %t", *got, tc.wantRole, tc.wantDelegate)
			}
			if in != original {
				t.Errorf("caller's principal was mutated: %+v", in)
			}
		})
	}
}
