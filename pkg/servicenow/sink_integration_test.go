package servicenow

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"fides/pkg/db"
	"fides/pkg/events"
)

func TestIntegrationExposureEventDeliveredOnce(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run servicenow integration tests")
	}
	ctx := context.Background()
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	org := uuid.New()
	name := "env-" + org.String()
	if _, err := pool.Exec(`INSERT INTO organizations (id, name) VALUES ($1, $2)`, org, "snow-"+org.String()[:8]); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(`DELETE FROM organizations WHERE id = $1`, org) })

	var mu sync.Mutex
	var sends int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), name) { // the database is shared with other tests
			mu.Lock()
			sends++
			mu.Unlock()
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	sink := NewITOMSink(fakeLoader{
		cfg:     Config{InstanceURL: srv.URL, AuthType: AuthBasic, ClientID: "u", Secret: "p"},
		enabled: true,
	})
	sink.newClient = func(cfg Config) (*Client, error) {
		return testClient(cfg.InstanceURL, cfg.AuthType, srv.Client()), nil
	}

	if err := events.Enqueue(ctx, pool, org, events.ExposureKEVListed, events.Exposure{
		ExposureID: uuid.New(), EnvironmentName: name, ServiceName: "api", VulnID: "CVE-1",
	}); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	d := events.NewDispatcher(pool, sink)
	for {
		n, err := d.DispatchBatch(ctx)
		if err != nil {
			t.Fatalf("dispatch: %v", err)
		}
		if n == 0 {
			break
		}
	}
	if _, err := d.DispatchBatch(ctx); err != nil {
		t.Fatalf("dispatch: %v", err)
	}

	var status string
	if err := pool.QueryRow(`SELECT status FROM integration_events WHERE org_id = $1`, org).Scan(&status); err != nil {
		t.Fatalf("status: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if sends != 1 || status != events.StatusDelivered {
		t.Fatalf("sends = %d, status = %q; want 1 and delivered", sends, status)
	}
}
