package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"fides/pkg/ai"
	"fides/pkg/crypto"
)

// writerKey mints a real Writer service-account key in the fixture's own
// tenant and returns its bearer token.
func writerKey(t *testing.T, f *routeAuthFixture) string {
	t.Helper()
	prefix := "rsv" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
	secret := "reserved-types-secret-" + uuid.NewString()
	hash, err := crypto.HashPassword(secret)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, f.pool, `INSERT INTO service_account_keys (service_account_id,prefix,key_hash) VALUES ($1,$2,$3)`,
		f.own["account"], prefix, hash)
	return keyScheme + prefix + "_" + secret
}

func postAttestationAs(t *testing.T, f *routeAuthFixture, token, typeName string) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"trail_id":%q,"name":"%s report","type_name":%q,"payload":"{\"ok\":true}"}`,
		f.own["trail"], typeName, typeName)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/attestations", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func countAttestations(t *testing.T, f *routeAuthFixture, typeName string) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(`SELECT count(*) FROM attestations WHERE trail_id = $1 AND type_name = $2`,
		f.own["trail"], typeName).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func countTrailAttestations(t *testing.T, f *routeAuthFixture) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(`SELECT count(*) FROM attestations WHERE trail_id = $1`, f.own["trail"]).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIntegrationReservedTypes(t *testing.T) {
	// The signed_by check below reads ledger v2 evidence inputs.
	t.Setenv("FIDES_LEDGER_EVIDENCE_V2", "true")
	f := newRouteAuthFixture(t)
	token := writerKey(t, f)

	// A Writer key cannot forge server evidence, and nothing is written.
	before := countTrailAttestations(t, f)
	if rec := postAttestationAs(t, f, token, SegregationOfDutiesAttestationType); rec.Code != http.StatusForbidden {
		t.Fatalf("Writer posting %s: %d %s, want 403", SegregationOfDutiesAttestationType, rec.Code, rec.Body.String())
	}
	if after := countTrailAttestations(t, f); after != before {
		t.Fatalf("rejected request changed the trail: %d attestations before, %d after", before, after)
	}

	// The server's own SoD path still records on the same trail. A committer
	// who also approves is a collision, which is recorded immediately.
	mustExec(t, f.pool, `UPDATE trails SET tags = '{"committer":"dev@example.invalid"}' WHERE id = $1`, f.own["trail"])
	mustExec(t, f.pool, `INSERT INTO trail_approvals (org_id,trail_id,approved_by,approver_kind) VALUES ($1,$2,'dev@example.invalid','session')`,
		f.own["org"], f.own["trail"])
	if _, err := f.server.recordSegregationOfDutiesAttestation(context.Background(),
		uuid.MustParse(f.own["org"]), uuid.MustParse(f.own["trail"])); err != nil {
		t.Fatalf("server SoD path: %v", err)
	}
	if n := countAttestations(t, f, SegregationOfDutiesAttestationType); n != 1 {
		t.Fatalf("server SoD path wrote %d segregation-of-duties rows, want 1", n)
	}
	var sodHash, sodSigned string
	if err := f.pool.QueryRow(`SELECT content_hash, COALESCE(jsonb_typeof(evidence_inputs->'signed_by'),'absent')
		FROM attestations WHERE trail_id = $1 AND type_name = $2`,
		f.own["trail"], SegregationOfDutiesAttestationType).Scan(&sodHash, &sodSigned); err != nil {
		t.Fatalf("server SoD row: %v", err)
	}
	if sodHash == "" {
		t.Fatal("server SoD row has no content_hash")
	}

	// slsa-provenance stays open to clients.
	if rec := postAttestationAs(t, f, token, "slsa-provenance"); rec.Code != http.StatusCreated {
		t.Fatalf("Writer posting slsa-provenance: %d %s, want 201", rec.Code, rec.Body.String())
	}
	var slsaSigned string
	if err := f.pool.QueryRow(`SELECT COALESCE(jsonb_typeof(evidence_inputs->'signed_by'),'absent')
		FROM attestations WHERE trail_id = $1 AND type_name = 'slsa-provenance'`, f.own["trail"]).Scan(&slsaSigned); err != nil {
		t.Fatal(err)
	}

	// The UPGRADING query tells ingest rows from server rows by this type.
	if sodSigned != "null" || slsaSigned != "string" {
		t.Fatalf("signed_by JSON types: server SoD %q, ingest SLSA %q; want null and string", sodSigned, slsaSigned)
	}
}

// assessFake is an LLM client that is none of the known providers, so
// ai.Describe reports it as "unknown" with no model.
type assessFake struct{}

func (assessFake) EvaluateAttestation(context.Context, string, string, string) (string, int, error) {
	return "fake assessment", 77, nil
}
func (assessFake) GeneratePolicy(context.Context, string, string) (string, error) { return "", nil }
func (assessFake) Chat(context.Context, []ai.ChatMessage, string) (string, error) { return "", nil }

func TestIntegrationLLMAssessmentRecordsModel(t *testing.T) {
	f := newRouteAuthFixture(t)
	f.server.LLM = assessFake{}
	token := writerKey(t, f)

	rec := postAttestationAs(t, f, token, "junit")
	if rec.Code != http.StatusCreated {
		t.Fatalf("post junit: %d %s, want 201", rec.Code, rec.Body.String())
	}
	var provider, model string
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := f.pool.QueryRow(`SELECT a.model_provider, a.model_name FROM llm_assessments a
			JOIN attestations t ON t.id = a.attestation_id
			WHERE t.trail_id = $1 AND t.type_name = 'junit'`, f.own["trail"]).Scan(&provider, &model)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no assessment recorded within 10s: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if provider != "unknown" || model != "unspecified" {
		t.Fatalf("assessment recorded provider %q model %q, want unknown/unspecified", provider, model)
	}
}
