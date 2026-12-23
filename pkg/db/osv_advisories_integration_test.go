package db

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// The OSV tables hold public data shared by every tenant: global, no org_id,
// no RLS, writable by fides_app.
func TestOSVAdvisoriesMigrationIntegration(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run OSV migration integration tests")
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

	matches, err := fs.Glob(migrationsFS, "migrations/*_osv_advisories.sql")
	if err != nil || len(matches) != 1 {
		t.Fatalf("want exactly 1 *_osv_advisories.sql migration, got %d (%v)", len(matches), err)
	}
	// The grant block only runs when fides_app exists, so create it and re-apply
	// the idempotent migration. Never drop the role; sibling tests share it.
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

	for _, table := range []string{"osv_advisories", "osv_affected"} {
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			var ok bool
			if err := conn.QueryRowContext(ctx, `SELECT has_table_privilege('fides_app', $1, $2)`, table, priv).Scan(&ok); err != nil {
				t.Fatalf("%s %s: %v", table, priv, err)
			}
			if !ok {
				t.Errorf("fides_app lacks %s on %s", priv, table)
			}
		}
		var rls, orgCol bool
		if err := conn.QueryRowContext(ctx, `SELECT relrowsecurity FROM pg_class WHERE oid = $1::regclass`, table).Scan(&rls); err != nil {
			t.Fatalf("%s rls: %v", table, err)
		}
		if rls {
			t.Errorf("%s has row level security; advisory tables are global", table)
		}
		if err := conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = 'org_id')`, table).Scan(&orgCol); err != nil {
			t.Fatalf("%s org_id: %v", table, err)
		}
		if orgCol {
			t.Errorf("%s has an org_id column; advisory tables are global", table)
		}
	}

	for constraint, want := range map[string]string{
		"p": "PRIMARY KEY (id, ecosystem)",
		"f": "FOREIGN KEY (advisory_id, ecosystem) REFERENCES osv_advisories(id, ecosystem) ON DELETE CASCADE",
	} {
		var def string
		if err := conn.QueryRowContext(ctx, `SELECT coalesce(string_agg(pg_get_constraintdef(oid), ';'), '') FROM pg_constraint
			WHERE contype = $1 AND conrelid IN ('osv_advisories'::regclass, 'osv_affected'::regclass)`, constraint).Scan(&def); err != nil {
			t.Fatalf("constraint %s: %v", constraint, err)
		}
		if def != want {
			t.Errorf("constraint %s = %q, want %q", constraint, def, want)
		}
	}
	for index, cols := range map[string]string{
		"idx_osv_affected_pkg":       "(ecosystem, package_name)",
		"idx_osv_affected_advisory":  "(advisory_id, ecosystem)",
		"idx_osv_advisories_aliases": "gin (aliases)",
	} {
		var def string
		if err := conn.QueryRowContext(ctx, `SELECT coalesce((SELECT indexdef FROM pg_indexes WHERE indexname = $1), '')`, index).Scan(&def); err != nil {
			t.Fatalf("index %s: %v", index, err)
		}
		if !strings.Contains(def, cols) {
			t.Errorf("index %s = %q, want %s", index, def, cols)
		}
	}
}
