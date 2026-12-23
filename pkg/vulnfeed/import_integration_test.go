package vulnfeed

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fidesdb "fides/pkg/db"

	_ "github.com/lib/pq"
)

func integrationDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run vulnfeed integration tests")
	}
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := fidesdb.Migrate(context.Background(), conn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return conn
}

type feedState struct {
	revision string
	at       time.Time
	rows     int
}

func readState(t *testing.T, conn *sql.DB, feed string) feedState {
	t.Helper()
	var s feedState
	if err := conn.QueryRow(`SELECT revision, imported_at, row_count FROM vuln_feed_state WHERE feed = $1`, feed).
		Scan(&s.revision, &s.at, &s.rows); err != nil {
		t.Fatalf("state %s: %v", feed, err)
	}
	return s
}

func count(t *testing.T, conn *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := conn.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil { // #nosec G202 -- fixed table names from the test
		t.Fatal(err)
	}
	return n
}

// rowsDigest is every stored row of table, in key order, so a test can
// assert the data itself survived (codex-diff r1 F7), not only the count.
func rowsDigest(t *testing.T, conn *sql.DB, table string) string {
	t.Helper()
	var d string
	if err := conn.QueryRow(`SELECT coalesce(string_agg(x::text, '|' ORDER BY x.cve_id), '') FROM ` + table + ` x`).Scan(&d); err != nil { // #nosec G202 -- fixed table names from the test
		t.Fatal(err)
	}
	return d
}

// holdLock takes the feed's advisory lock in a transaction until the returned func runs.
func holdLock(t *testing.T, conn *sql.DB, feed string) func() {
	t.Helper()
	tx, err := conn.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, "fides-vulnfeed-"+feed); err != nil {
		t.Fatal(err)
	}
	return func() { _ = tx.Rollback() }
}

func setPrecheckHook(t *testing.T, fn func()) {
	t.Helper()
	afterPrecheck = fn
	t.Cleanup(func() { afterPrecheck = nil })
}

func writeKEV(t *testing.T, dir, catalog string, cves ...string) {
	t.Helper()
	var items []string
	for _, c := range cves {
		items = append(items, `{"cveID":"`+c+`","vendorProject":"V","product":"P","dateAdded":"2024-01-02","dueDate":"","knownRansomwareCampaignUse":"Unknown"}`)
	}
	doc := `{"catalogVersion":"` + catalog + `","vulnerabilities":[` + strings.Join(items, ",") + `]}`
	if err := os.WriteFile(filepath.Join(dir, KEVFile), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationImportKEV(t *testing.T) {
	conn := integrationDB(t)
	ctx := context.Background()
	if _, err := conn.Exec(`DELETE FROM kev_entries; DELETE FROM vuln_feed_state WHERE feed = 'kev'`); err != nil {
		t.Fatal(err)
	}

	rev, n, err := ImportKEV(ctx, conn, DirOpener("testdata"))
	if err != nil || rev != "2026.12.05" || n != 3 {
		t.Fatalf("first import: rev %q n %d err %v", rev, n, err)
	}
	var ransom bool
	var due sql.NullTime
	if err := conn.QueryRow(`SELECT known_ransomware, due_date FROM kev_entries WHERE cve_id = 'CVE-2021-44228'`).Scan(&ransom, &due); err != nil || !ransom || !due.Valid {
		t.Fatalf("log4j row: ransom %v due %v err %v", ransom, due, err)
	}
	first := readState(t, conn, "kev")
	if first.revision != "2026.12.05" || first.rows != 3 || count(t, conn, "kev_entries") != 3 {
		t.Fatalf("state after first import: %+v", first)
	}

	// Same revision: nothing written.
	if rev, n, err := ImportKEV(ctx, conn, DirOpener("testdata")); err != nil || rev != "2026.12.05" || n != 0 {
		t.Fatalf("re-import: rev %q n %d err %v", rev, n, err)
	}
	if got := readState(t, conn, "kev"); !got.at.Equal(first.at) {
		t.Fatalf("re-import changed imported_at: %v -> %v", first.at, got.at)
	}

	// New revision replaces the rows.
	dir := t.TempDir()
	writeKEV(t, dir, "2026.12.06", "CVE-2025-0001", "CVE-2025-0002")
	if _, n, err := ImportKEV(ctx, conn, DirOpener(dir)); err != nil || n != 2 {
		t.Fatalf("new revision: n %d err %v", n, err)
	}
	if count(t, conn, "kev_entries") != 2 || readState(t, conn, "kev").revision != "2026.12.06" {
		t.Fatal("new revision did not replace the rows")
	}

	t.Run("recheck under lock", func(t *testing.T) {
		writeKEV(t, dir, "2026.12.07", "CVE-2025-0003")
		var inner feedState
		setPrecheckHook(t, func() {
			afterPrecheck = nil
			if _, n, err := ImportKEV(ctx, conn, DirOpener(dir)); err != nil || n != 1 {
				t.Fatalf("inner import: n %d err %v", n, err)
			}
			inner = readState(t, conn, "kev")
		})
		rev, n, err := ImportKEV(ctx, conn, DirOpener(dir))
		if err != nil || rev != "2026.12.07" || n != 0 {
			t.Fatalf("outer import: rev %q n %d err %v, want n=0", rev, n, err)
		}
		if got := readState(t, conn, "kev"); !got.at.Equal(inner.at) {
			t.Fatalf("outer import rewrote the feed: imported_at %v -> %v", inner.at, got.at)
		}
	})

	t.Run("different revision committed between the reads", func(t *testing.T) {
		// codex-diff r1 F6: a stale R2 must not overwrite an R3 committed after its pre-check.
		newer := t.TempDir()
		writeKEV(t, newer, "2026.12.30", "CVE-2025-0030")
		writeKEV(t, dir, "2026.12.29", "CVE-2025-0029")
		setPrecheckHook(t, func() {
			afterPrecheck = nil
			if _, n, err := ImportKEV(ctx, conn, DirOpener(newer)); err != nil || n != 1 {
				t.Fatalf("inner import: n %d err %v", n, err)
			}
		})
		if _, _, err := ImportKEV(ctx, conn, DirOpener(dir)); !errors.Is(err, ErrBusy) {
			t.Fatalf("stale import: err %v, want ErrBusy", err)
		}
		if got := readState(t, conn, "kev"); got.revision != "2026.12.30" || rowsDigest(t, conn, "kev_entries") == "" ||
			!strings.Contains(rowsDigest(t, conn, "kev_entries"), "CVE-2025-0030") {
			t.Fatalf("stale import overwrote the newer revision: %+v", got)
		}
		// Back to a known single-row state for the subtests below.
		writeKEV(t, dir, "2026.12.31", "CVE-2025-0003")
		if _, n, err := ImportKEV(ctx, conn, DirOpener(dir)); err != nil || n != 1 {
			t.Fatalf("reset import: n %d err %v", n, err)
		}
	})

	t.Run("busy", func(t *testing.T) {
		before := readState(t, conn, "kev")
		beforeRows := rowsDigest(t, conn, "kev_entries")
		writeKEV(t, dir, "2026.12.08", "CVE-2025-0004", "CVE-2025-0005")
		release := holdLock(t, conn, "kev")
		defer release()
		if _, _, err := ImportKEV(ctx, conn, DirOpener(dir)); !errors.Is(err, ErrBusy) {
			t.Fatalf("err %v, want ErrBusy", err)
		}
		if got := readState(t, conn, "kev"); got != before || rowsDigest(t, conn, "kev_entries") != beforeRows {
			t.Fatalf("busy import wrote: %+v", got)
		}
	})

	t.Run("rejected import keeps everything", func(t *testing.T) {
		before := readState(t, conn, "kev")
		beforeRows := rowsDigest(t, conn, "kev_entries")
		garbage := func() {
			writeKEV(t, dir, "2026.12.09", "CVE-2025-0006")
			f, err := os.OpenFile(filepath.Join(dir, KEVFile), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("garbage")
			f.Close()
		}
		noCVE := func() { // codex-diff r1 F1
			if err := os.WriteFile(filepath.Join(dir, KEVFile), []byte(`{"catalogVersion":"2026.12.10","vulnerabilities":[{}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for name, write := range map[string]func(){"trailing garbage": garbage, "entry without CVE": noCVE} {
			write()
			if _, _, err := ImportKEV(ctx, conn, DirOpener(dir)); err == nil {
				t.Fatalf("%s: import must fail", name)
			}
			if got := readState(t, conn, "kev"); got != before || rowsDigest(t, conn, "kev_entries") != beforeRows {
				t.Fatalf("%s: rejected import changed state: %+v -> %+v", name, before, got)
			}
		}
	})
}

func writeEPSS(t *testing.T, dir string, body []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, EPSSFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func epssFile(t *testing.T, ts, rows string) []byte {
	return gz(t, "#model_version:v2026.06.15,score_date:"+ts+"\ncve,epss,percentile\n"+rows)
}

func TestIntegrationImportEPSS(t *testing.T) {
	conn := integrationDB(t)
	ctx := context.Background()
	if _, err := conn.Exec(`DELETE FROM epss_scores; DELETE FROM vuln_feed_state WHERE feed = 'epss'`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	open := DirOpener(dir)

	writeEPSS(t, dir, epssFile(t, "2026-12-05T00:00:00+0000", goodRows(5)))
	rev, n, err := ImportEPSS(ctx, conn, open)
	if err != nil || rev != "2026-12-05T00:00:00+0000" || n != 5 {
		t.Fatalf("first import: rev %q n %d err %v", rev, n, err)
	}
	var score float64
	var date time.Time
	if err := conn.QueryRow(`SELECT score, score_date FROM epss_scores WHERE cve_id = 'CVE-2024-10003'`).Scan(&score, &date); err != nil ||
		score != 0.00003 || date.Format("2006-01-02") != "2026-12-05" {
		t.Fatalf("row: score %v date %v err %v", score, date, err)
	}
	first := readState(t, conn, "epss")
	if first.rows != 5 {
		t.Fatalf("state: %+v", first)
	}

	if _, n, err := ImportEPSS(ctx, conn, open); err != nil || n != 0 {
		t.Fatalf("re-import: n %d err %v", n, err)
	}
	if got := readState(t, conn, "epss"); !got.at.Equal(first.at) {
		t.Fatal("re-import changed imported_at")
	}

	writeEPSS(t, dir, epssFile(t, "2026-12-06T00:00:00Z", "CVE-2025-0001,0.5,0.5\nCVE-2025-0002,0.25,0.75\n"))
	if _, n, err := ImportEPSS(ctx, conn, open); err != nil || n != 2 {
		t.Fatalf("new revision: n %d err %v", n, err)
	}
	if count(t, conn, "epss_scores") != 2 {
		t.Fatal("new revision did not replace the rows")
	}

	t.Run("recheck under lock", func(t *testing.T) {
		writeEPSS(t, dir, epssFile(t, "2026-12-07T00:00:00Z", "CVE-2025-0003,0.5,0.5\n"))
		var inner feedState
		setPrecheckHook(t, func() {
			afterPrecheck = nil
			if _, n, err := ImportEPSS(ctx, conn, open); err != nil || n != 1 {
				t.Fatalf("inner import: n %d err %v", n, err)
			}
			inner = readState(t, conn, "epss")
		})
		if _, n, err := ImportEPSS(ctx, conn, open); err != nil || n != 0 {
			t.Fatalf("outer import: n %d err %v, want n=0", n, err)
		}
		if got := readState(t, conn, "epss"); !got.at.Equal(inner.at) {
			t.Fatalf("outer import rewrote the feed: imported_at %v -> %v", inner.at, got.at)
		}
	})

	t.Run("different revision committed between the reads", func(t *testing.T) {
		// codex-diff r1 F6: a stale R2 must not overwrite an R3 committed after its pre-check.
		newer := t.TempDir()
		writeEPSS(t, newer, epssFile(t, "2026-12-30T00:00:00Z", "CVE-2025-0030,0.5,0.5\n"))
		writeEPSS(t, dir, epssFile(t, "2026-12-29T00:00:00Z", "CVE-2025-0029,0.5,0.5\n"))
		setPrecheckHook(t, func() {
			afterPrecheck = nil
			if _, n, err := ImportEPSS(ctx, conn, DirOpener(newer)); err != nil || n != 1 {
				t.Fatalf("inner import: n %d err %v", n, err)
			}
		})
		if _, _, err := ImportEPSS(ctx, conn, open); !errors.Is(err, ErrBusy) {
			t.Fatalf("stale import: err %v, want ErrBusy", err)
		}
		if got := readState(t, conn, "epss"); got.revision != "2026-12-30T00:00:00Z" ||
			!strings.Contains(rowsDigest(t, conn, "epss_scores"), "CVE-2025-0030") {
			t.Fatalf("stale import overwrote the newer revision: %+v", got)
		}
		writeEPSS(t, dir, epssFile(t, "2026-12-31T00:00:00Z", "CVE-2025-0003,0.5,0.5\n"))
		if _, n, err := ImportEPSS(ctx, conn, open); err != nil || n != 1 {
			t.Fatalf("reset import: n %d err %v", n, err)
		}
	})

	t.Run("busy", func(t *testing.T) {
		before := readState(t, conn, "epss")
		beforeRows := rowsDigest(t, conn, "epss_scores")
		writeEPSS(t, dir, epssFile(t, "2026-12-08T00:00:00Z", goodRows(3)))
		release := holdLock(t, conn, "epss")
		defer release()
		if _, _, err := ImportEPSS(ctx, conn, open); !errors.Is(err, ErrBusy) {
			t.Fatalf("err %v, want ErrBusy", err)
		}
		if got := readState(t, conn, "epss"); got != before || rowsDigest(t, conn, "epss_scores") != beforeRows {
			t.Fatalf("busy import wrote: %+v", got)
		}
	})

	t.Run("rejected imports keep everything", func(t *testing.T) {
		before := readState(t, conn, "epss")
		beforeRows := rowsDigest(t, conn, "epss_scores")
		full := epssFile(t, "2026-12-09T00:00:00Z", goodRows(5000))
		for name, body := range map[string][]byte{
			"2% bad rows":    epssFile(t, "2026-12-09T00:00:00Z", goodRows(98)+"CVE-1,x,0.5\nCVE-2,NaN,0.5\n"),
			"truncated gzip": full[:len(full)/2],
		} {
			writeEPSS(t, dir, body)
			if _, _, err := ImportEPSS(ctx, conn, open); err == nil {
				t.Fatalf("%s: import must fail", name)
			}
			if got := readState(t, conn, "epss"); got != before || rowsDigest(t, conn, "epss_scores") != beforeRows {
				t.Fatalf("%s: rejected import changed state: %+v -> %+v", name, before, got)
			}
		}
	})
}
