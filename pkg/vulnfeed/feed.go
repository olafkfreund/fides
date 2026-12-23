// Package vulnfeed imports public vulnerability feeds (CISA KEV, FIRST EPSS,
// OSV) into global tables and matches package versions against OSV ranges. It only ever reads whole public files, downloaded or
// dropped into a directory; it never sends tenant data anywhere.
package vulnfeed

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"fides/internal/outbound"

	"github.com/lib/pq"
)

// Opener returns the named feed file. Download mode fetches it over HTTPS;
// import mode opens it from a directory. Tests use a directory of fixtures.
type Opener func(ctx context.Context, name string) (io.ReadCloser, error)

// Feed file names: the keys of the URL map and the file names in import mode.
const (
	KEVFile  = "known_exploited_vulnerabilities.json"
	EPSSFile = "epss_scores-current.csv.gz"
)

// DefaultURLs, verified 2026-12-23: KEV 200 application/json; EPSS 302
// same-origin to epss_scores-YYYY-MM-DD.csv.gz (allowed by outbound's
// same-origin redirect rule). EPSS moved from epss.cyentia.com in 2025.
var DefaultURLs = map[string]string{
	KEVFile:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	EPSSFile: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
}

// Size caps (vars so tests can shrink them). EPSS is capped after gunzip.
var (
	kevMax  int64 = 50 << 20
	epssMax int64 = 100 << 20
	osvMax  int64 = 2 << 30 // the zip, not its contents
)

// ErrTooLarge is returned once a feed passes its size cap. A cap must fail,
// never truncate: a truncated CSV would replace a table with a partial set.
var ErrTooLarge = errors.New("vulnfeed: feed exceeds its size cap")

type capReader struct {
	r    io.Reader
	left int64
}

func newCapReader(r io.Reader, max int64) *capReader { return &capReader{r: r, left: max} }

func (c *capReader) Read(p []byte) (int, error) {
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

// DirOpener opens feed files from dir. filepath.Base stops path traversal.
func DirOpener(dir string) Opener {
	return func(_ context.Context, name string) (io.ReadCloser, error) {
		return os.Open(filepath.Join(dir, filepath.Base(name))) // #nosec G304 -- name reduced to its base inside the operator's dir
	}
}

// HTTPSOpener GETs urls[name] with c. Unknown names, non-https URLs and
// non-200 answers are errors; the body is capped at the feed's limit.
func HTTPSOpener(c *http.Client, urls map[string]string) Opener {
	return func(ctx context.Context, name string) (io.ReadCloser, error) {
		raw, ok := urls[name]
		if !ok {
			return nil, fmt.Errorf("vulnfeed: no URL for %q", name)
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" {
			return nil, fmt.Errorf("vulnfeed: %s: URL must be https", name)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("vulnfeed: %s: HTTP %d", name, resp.StatusCode)
		}
		max := kevMax
		switch {
		case name == EPSSFile:
			max = epssMax
		case strings.HasPrefix(name, "osv-"):
			max = osvMax
		}
		return struct {
			io.Reader
			io.Closer
		}{newCapReader(resp.Body, max), resp.Body}, nil
	}
}

const defaultInterval = 24 * time.Hour

type config struct {
	mode, dir   string
	interval    time.Duration
	badInterval bool
}

func readConfig() config {
	c := config{mode: os.Getenv("FIDES_VULN_FEEDS"), dir: os.Getenv("FIDES_VULN_FEEDS_DIR"), interval: defaultInterval}
	if v := os.Getenv("FIDES_VULN_FEEDS_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			c.interval = d
		} else {
			c.badInterval = true
		}
	}
	return c
}

// FromEnv builds the opener from FIDES_VULN_FEEDS (off|download|import),
// FIDES_VULN_FEEDS_DIR and FIDES_VULN_FEEDS_INTERVAL. ok is false unless a
// valid mode is configured; anything else runs nothing.
func FromEnv() (open Opener, interval time.Duration, ok bool) {
	c := readConfig()
	switch {
	case c.mode == "download":
		return HTTPSOpener(outbound.NewHTTPSClient(30*time.Minute) /* covers the whole body; the npm dump is large */, DefaultURLs), c.interval, true
	case c.mode == "import" && c.dir != "":
		return DirOpener(c.dir), c.interval, true
	}
	return nil, c.interval, false
}

// WarnVulnFeedConfig logs misconfiguration at startup, in the style of
// api.WarnLedgerConfig.
func WarnVulnFeedConfig() {
	c := readConfig()
	switch c.mode {
	case "", "off":
		return
	case "download", "import":
	default:
		log.Printf("vulnfeed: unknown FIDES_VULN_FEEDS=%q (want off, download or import); feeds disabled", c.mode)
		return
	}
	if c.mode == "import" && c.dir == "" {
		log.Printf("vulnfeed: FIDES_VULN_FEEDS=import needs FIDES_VULN_FEEDS_DIR; feeds disabled")
		return
	}
	if c.badInterval {
		log.Printf("vulnfeed: invalid FIDES_VULN_FEEDS_INTERVAL; using %s", defaultInterval)
	}
	log.Printf("vulnfeed: mode=%s interval=%s", c.mode, c.interval)
}

// ErrBusy means another replica holds the feed's import lock; retry next tick.
var ErrBusy = errors.New("vulnfeed: another import holds the lock")

// afterPrecheck is a test hook run between the revision pre-check and the
// lock, so a test can commit the same revision in that window (D8).
var afterPrecheck func()

func storedRevision(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, feed string) (string, error) {
	var rev string
	err := q.QueryRowContext(ctx, `SELECT revision FROM vuln_feed_state WHERE feed = $1`, feed).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return rev, err
}

// cveID matches CVE-YYYY-NNNN... (at most 28 characters, within VARCHAR(32)).
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

func validRevision(rev string) error {
	if rev == "" || len(rev) > 128 {
		return fmt.Errorf("vulnfeed: revision must be 1-128 characters, got %d", len(rev))
	}
	return nil
}

// lockedImport runs fill in one transaction under a per-feed advisory lock and
// records the revision. Any error rolls everything back and leaves the previous
// revision in place. n == 0 with a nil error means the revision was already
// stored.
func lockedImport(ctx context.Context, db *sql.DB, feed, revision string, fill func(*sql.Tx) (int, error)) (int, error) {
	if err := validRevision(revision); err != nil {
		return 0, err
	}
	pre, err := storedRevision(ctx, db, feed)
	if err != nil {
		return 0, err
	}
	if pre == revision {
		return 0, nil
	}
	if afterPrecheck != nil {
		afterPrecheck()
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var locked bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtext($1))`, "fides-vulnfeed-"+feed).Scan(&locked); err != nil {
		return 0, err
	}
	if !locked {
		return 0, ErrBusy
	}
	// Another replica may have committed since the pre-check: the same
	// revision means nothing to do; a different one means our file may be
	// older, so back off rather than overwrite it (revisions are opaque, not
	// ordered). The next tick re-reads the feed.
	if stored, err := storedRevision(ctx, tx, feed); err != nil {
		return 0, err
	} else if stored == revision {
		return 0, nil
	} else if stored != pre {
		return 0, fmt.Errorf("%w: feed changed to another revision during the import", ErrBusy)
	}
	n, err := fill(tx)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO vuln_feed_state (feed, revision, imported_at, row_count)
		VALUES ($1, $2, now(), $3)
		ON CONFLICT (feed) DO UPDATE SET revision = EXCLUDED.revision, imported_at = now(), row_count = EXCLUDED.row_count`,
		feed, revision, n); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// copyInto streams the rows fill produces into table with one COPY statement.
func copyInto(ctx context.Context, tx *sql.Tx, table string, cols []string,
	fill func(copyRow func(args ...any) error) (int, error)) (int, error) {
	quoted := make([]string, len(cols))
	for i, c := range cols {
		quoted[i] = pq.QuoteIdentifier(c)
	}
	copySQL := "COPY " + pq.QuoteIdentifier(table) + " (" + strings.Join(quoted, ", ") + ") FROM STDIN" // #nosec G202 -- table and columns are package constants, quoted
	stmt, err := tx.PrepareContext(ctx, copySQL)                                                        //nolint:sqlclosecheck // closed on every path below and the last Close reports the COPY error
	if err != nil {
		return 0, err
	}
	n, err := fill(func(args ...any) error {
		_, err := stmt.ExecContext(ctx, args...)
		return err
	})
	if err != nil {
		_ = stmt.Close()
		return 0, err
	}
	if _, err := stmt.ExecContext(ctx); err != nil { // flushes the buffered COPY rows
		_ = stmt.Close()
		return 0, err
	}
	if err := stmt.Close(); err != nil {
		return 0, err
	}
	return n, nil
}

// replaceFeed swaps all of a feed's rows for a new revision (see lockedImport).
func replaceFeed(ctx context.Context, db *sql.DB, feed, revision, table string, cols []string,
	fill func(copyRow func(args ...any) error) (int, error)) (int, error) {
	return lockedImport(ctx, db, feed, revision, func(tx *sql.Tx) (int, error) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+pq.QuoteIdentifier(table)); err != nil { // #nosec G202 -- table is a package constant (kev_entries or epss_scores), quoted
			return 0, err
		}
		return copyInto(ctx, tx, table, cols, fill)
	})
}
