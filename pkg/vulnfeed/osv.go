package vulnfeed

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lib/pq"
)

// osvEcosystems are the dumps that can be imported. Only these names reach a
// URL, a file name or a feed key.
var osvEcosystems = []string{"Go", "npm", "PyPI", "Maven", "crates.io", "RubyGems", "NuGet", "Packagist"}

func osvFile(ecosystem string) string { return "osv-" + ecosystem + ".zip" }

func init() {
	for _, e := range osvEcosystems {
		DefaultURLs[osvFile(e)] = "https://osv-vulnerabilities.storage.googleapis.com/" + e + "/all.zip"
	}
}

// osvEntryMax caps one uncompressed advisory (a var so tests can shrink it).
var osvEntryMax int64 = 5 << 20

type osvRecord struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Published *time.Time `json:"published"`
	Withdrawn *time.Time `json:"withdrawn"`
	Summary   string     `json:"summary"`
	Aliases   []string   `json:"aliases"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges   []Range  `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	DatabaseSpecific json.RawMessage `json:"database_specific"` // free form
}

func (r *osvRecord) severity() string {
	var d struct {
		Severity string `json:"severity"`
	}
	_ = json.Unmarshal(r.DatabaseSpecific, &d) // absent or another shape: UNKNOWN
	return normalizeSeverity(d.Severity)
}

// normalizeSeverity is a copy of #581's evidence.NormalizeSeverity.
// shortcut: private copy, switch to the shared one once #581 is merged.
func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "CRITICAL"
	case "high", "error":
		return "HIGH"
	case "medium", "moderate", "warning":
		return "MEDIUM"
	case "low", "note", "negligible":
		return "LOW"
	}
	return "UNKNOWN"
}

// noNUL drops NUL bytes, which neither TEXT nor JSONB can hold.
func noNUL(s string) string { return strings.ReplaceAll(s, "\x00", "") }

func noNULs(in []string) []string {
	out := make([]string, len(in)) // never nil: pq.Array(nil) is NULL
	for i, s := range in {
		out[i] = noNUL(s)
	}
	return out
}

func cleanRanges(in []Range) []Range {
	out := make([]Range, len(in)) // never nil: it must encode as a JSON array
	for i, r := range in {
		events := make([]Event, len(r.Events))
		for j, e := range r.Events {
			events[j] = Event{noNUL(e.Introduced), noNUL(e.Fixed), noNUL(e.LastAffected), noNUL(e.Limit)}
		}
		out[i] = Range{Type: noNUL(r.Type), Events: events}
	}
	return out
}

// readOSVEntry parses one advisory; a nil record means it is over osvEntryMax.
// The size is measured on the bytes read, not taken from the zip header.
func readOSVEntry(f *zip.File) (*osvRecord, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, osvEntryMax+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > osvEntryMax {
		return nil, nil
	}
	rec := new(osvRecord)
	if err := json.Unmarshal(data, rec); err != nil {
		return nil, err
	}
	rec.ID = noNUL(rec.ID)
	if rec.ID == "" || rec.Modified.IsZero() {
		return nil, errors.New("advisory without id or modified")
	}
	return rec, nil
}

// copyOSV replaces one ecosystem's rows from the dump: pass 1 the advisories,
// pass 2 their affected packages (one connection runs one COPY at a time).
// Zip entry names are only checked for their suffix, never used as paths.
func copyOSV(ctx context.Context, tx *sql.Tx, zr *zip.Reader, ecosystem string) (int, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM osv_advisories WHERE ecosystem = $1`, ecosystem); err != nil {
		return 0, err
	}
	var oversized, longID, duplicate, badName int
	accepted := map[string]*zip.File{} // id to the one entry that owns it
	n, err := copyInto(ctx, tx, "osv_advisories",
		[]string{"id", "ecosystem", "aliases", "summary", "severity", "published", "modified", "withdrawn"},
		func(copyRow func(args ...any) error) (int, error) {
			for _, f := range zr.File {
				if !strings.HasSuffix(f.Name, ".json") {
					continue
				}
				rec, err := readOSVEntry(f)
				switch {
				case err != nil:
					return 0, fmt.Errorf("vulnfeed: osv %s: bad advisory: %w", ecosystem, err)
				case rec == nil:
					oversized++
				case utf8.RuneCountInString(rec.ID) > 128:
					longID++
				case accepted[rec.ID] != nil:
					duplicate++
				default:
					accepted[rec.ID] = f
					if err := copyRow(rec.ID, ecosystem, pq.Array(noNULs(rec.Aliases)), noNUL(rec.Summary),
						rec.severity(), rec.Published, rec.Modified, rec.Withdrawn); err != nil {
						return 0, err
					}
				}
			}
			if len(accepted) == 0 {
				return 0, fmt.Errorf("vulnfeed: osv %s: dump has no advisories", ecosystem)
			}
			return len(accepted), nil
		})
	if err != nil {
		return 0, err
	}
	if _, err := copyInto(ctx, tx, "osv_affected",
		[]string{"advisory_id", "ecosystem", "package_name", "ranges", "versions"},
		func(copyRow func(args ...any) error) (int, error) {
			for _, f := range zr.File {
				if !strings.HasSuffix(f.Name, ".json") {
					continue
				}
				rec, err := readOSVEntry(f)
				if err != nil {
					return 0, err
				}
				if rec == nil || accepted[rec.ID] != f {
					continue
				}
				for _, a := range rec.Affected {
					if a.Package.Ecosystem != ecosystem {
						continue
					}
					name := NormalizeName(ecosystem, noNUL(a.Package.Name))
					if name == "" || utf8.RuneCountInString(name) > 512 {
						badName++
						continue
					}
					ranges, err := json.Marshal(cleanRanges(a.Ranges))
					if err != nil {
						return 0, err
					}
					// ranges as a string: COPY would encode []byte as bytea.
					if err := copyRow(rec.ID, ecosystem, name, string(ranges), pq.Array(noNULs(a.Versions))); err != nil {
						return 0, err
					}
				}
			}
			return 0, nil
		}); err != nil {
		return 0, err
	}
	if oversized+longID+duplicate+badName > 0 {
		log.Printf("vulnfeed: osv:%s skipped %d oversized, %d long-id, %d duplicate entries and %d bad package names",
			ecosystem, oversized, longID, duplicate, badName)
	}
	return n, nil
}

// ImportOSV replaces one ecosystem's advisories with its OSV dump. The revision
// is the sha256 of the zip; n counts advisories.
func ImportOSV(ctx context.Context, db *sql.DB, open Opener, ecosystem string) (string, int, error) {
	if !slices.Contains(osvEcosystems, ecosystem) {
		return "", 0, fmt.Errorf("vulnfeed: unknown OSV ecosystem %q", ecosystem)
	}
	rc, err := open(ctx, osvFile(ecosystem))
	if err != nil {
		return "", 0, err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp("", "fides-osv-*.zip") // a zip needs random access
	if err != nil {
		return "", 0, err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	h := sha256.New()
	// Capped here too: DirOpener has no cap of its own.
	size, err := io.Copy(io.MultiWriter(tmp, h), newCapReader(rc, osvMax))
	if err != nil {
		return "", 0, err
	}
	rev := hex.EncodeToString(h.Sum(nil))
	zr, err := zip.NewReader(tmp, size)
	if err != nil {
		return rev, 0, fmt.Errorf("vulnfeed: osv %s: %w", ecosystem, err)
	}
	n, err := lockedImport(ctx, db, "osv:"+ecosystem, rev, func(tx *sql.Tx) (int, error) {
		return copyOSV(ctx, tx, zr, ecosystem)
	})
	return rev, n, err
}

// OSVImporters returns one importer per ecosystem named in
// FIDES_VULN_FEED_ECOSYSTEMS (comma separated). Unset or empty imports no OSV
// data; unknown names are logged and skipped.
func OSVImporters() []Importer {
	var out []Importer
	seen := map[string]bool{}
	for _, e := range strings.Split(os.Getenv("FIDES_VULN_FEED_ECOSYSTEMS"), ",") {
		e = strings.TrimSpace(e)
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		if !slices.Contains(osvEcosystems, e) {
			log.Printf("vulnfeed: unknown ecosystem %q in FIDES_VULN_FEED_ECOSYSTEMS; skipped (want %s)", e, strings.Join(osvEcosystems, ","))
			continue
		}
		out = append(out, Importer{Name: "osv:" + e, Fn: func(ctx context.Context, db *sql.DB, open Opener) (string, int, error) {
			return ImportOSV(ctx, db, open, e)
		}})
	}
	return out
}
