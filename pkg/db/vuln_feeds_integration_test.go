package db

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"testing"
)

// The vulnerability feed tables hold public data shared by every tenant, so
// they are deliberately global: no org_id, no RLS, readable by fides_app.
func TestVulnFeedGrantsIntegration(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run vuln feed grant integration tests")
	}
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer conn.Close()
	ctx := context.Background()
	if err := Migrate(ctx, conn); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	matches, err := fs.Glob(migrationsFS, "migrations/*_vuln_feeds.sql")
	if err != nil || len(matches) != 1 {
		t.Fatalf("want exactly 1 *_vuln_feeds.sql migration, got %d (%v)", len(matches), err)
	}
	// The grant block only runs when fides_app exists, and the shared test
	// database may have migrated before it did: create it, then re-apply the
	// idempotent migration. Never drop the role; sibling tests share it.
	if _, err := conn.ExecContext(ctx, `DO $$ BEGIN
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
			CREATE ROLE fides_app NOLOGIN;
		END IF; END $$`); err != nil {
		t.Fatalf("create fides_app: %v", err)
	}
	body, err := fs.ReadFile(migrationsFS, matches[0])
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	if _, err := conn.ExecContext(ctx, string(body)); err != nil {
		t.Fatalf("re-apply %s: %v", matches[0], err)
	}

	for _, table := range []string{"vuln_feed_state", "kev_entries", "epss_scores"} {
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			var ok bool
			if err := conn.QueryRowContext(ctx, `SELECT has_table_privilege('fides_app', $1, $2)`, table, priv).Scan(&ok); err != nil {
				t.Fatalf("%s %s: %v", table, priv, err)
			}
			if !ok {
				t.Errorf("fides_app lacks %s on %s", priv, table)
			}
		}
		var rls bool
		if err := conn.QueryRowContext(ctx, `SELECT relrowsecurity FROM pg_class WHERE oid = $1::regclass`, table).Scan(&rls); err != nil {
			t.Fatalf("%s rls: %v", table, err)
		}
		if rls {
			t.Errorf("%s has row level security; feed tables are global", table)
		}
		var orgCol bool
		if err := conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = 'org_id')`, table).Scan(&orgCol); err != nil {
			t.Fatalf("%s org_id: %v", table, err)
		}
		if orgCol {
			t.Errorf("%s has an org_id column; feed tables are global", table)
		}
	}
}
