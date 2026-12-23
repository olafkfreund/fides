package db

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/lib/pq"
)

// TestEnvironmentTierMigrationIntegration applies 0035 to a pre-existing
// environment row: nothing is inferred, a rerun is harmless, and the CHECK is
// added to this table even when another schema's environments already has a
// constraint of the same name (the shared test database's public schema).
func TestEnvironmentTierMigrationIntegration(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run the environment tier migration test")
	}
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	// Make sure public.environments carries the constraint, so a name-only
	// guard would wrongly skip adding it to the temp table below.
	if err := Migrate(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TEMP TABLE environments (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(), org_id UUID, name TEXT, type TEXT
	);
	SET LOCAL search_path = pg_temp;
	INSERT INTO environments (name, type) VALUES ('prod-eks', 'k8s')`); err != nil {
		t.Fatal(err)
	}
	migration, err := migrationsFS.ReadFile("migrations/0035_environment_tier.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := tx.Exec(string(migration)); err != nil {
			t.Fatalf("apply %d: %v", i+1, err)
		}
	}
	var unset bool
	if err := tx.QueryRow(`SELECT tier IS NULL FROM environments`).Scan(&unset); err != nil || !unset {
		t.Fatalf("existing row tier IS NULL = %v (err %v), want true", unset, err)
	}
	if _, err := tx.Exec(`SAVEPOINT bad_tier`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(`UPDATE environments SET tier = 'prod'`)
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "23514" {
		t.Fatalf("tier 'prod': err = %v, want SQLSTATE 23514", err)
	}
	if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT bad_tier`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE environments SET tier = 'production'`); err != nil {
		t.Fatalf("tier 'production': %v", err)
	}
}
