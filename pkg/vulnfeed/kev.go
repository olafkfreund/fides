package vulnfeed

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

type kevEntry struct {
	CVE                string
	Vendor, Product    string
	DateAdded, DueDate *time.Time
	Ransomware         bool
}

// parseKEV decodes exactly one CISA KEV JSON document within kevMax bytes.
func parseKEV(r io.Reader) (string, []kevEntry, error) {
	var doc struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			DateAdded  string `json:"dateAdded"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	dec := json.NewDecoder(newCapReader(r, kevMax))
	if err := dec.Decode(&doc); err != nil {
		return "", nil, fmt.Errorf("vulnfeed: kev: %w", err)
	}
	// One document and nothing after it, all within the cap.
	if err := dec.Decode(&json.RawMessage{}); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("trailing data after the catalog")
		}
		return "", nil, fmt.Errorf("vulnfeed: kev: %w", err)
	}
	if err := validRevision(doc.CatalogVersion); err != nil {
		return "", nil, err
	}
	if len(doc.Vulnerabilities) == 0 {
		return "", nil, errors.New("vulnfeed: kev: catalog has no entries")
	}
	out := make([]kevEntry, 0, len(doc.Vulnerabilities))
	for i, v := range doc.Vulnerabilities {
		// One malformed entry fails the whole catalog: a blank key would
		// otherwise replace every valid row.
		if !cveID.MatchString(v.CVE) {
			return "", nil, fmt.Errorf("vulnfeed: kev: entry %d has no valid cveID", i)
		}
		out = append(out, kevEntry{
			CVE:        v.CVE,
			Vendor:     truncRunes(v.Vendor, 255),
			Product:    truncRunes(v.Product, 255),
			DateAdded:  parseDate(v.DateAdded),
			DueDate:    parseDate(v.DueDate),
			Ransomware: v.Ransomware == "Known",
		})
	}
	return doc.CatalogVersion, out, nil
}

func parseDate(s string) *time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return nil
	}
	return &t
}

func truncRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// ImportKEV loads the CISA KEV catalog. It writes nothing when the catalog
// version is already stored.
func ImportKEV(ctx context.Context, db *sql.DB, open Opener) (string, int, error) {
	rc, err := open(ctx, KEVFile)
	if err != nil {
		return "", 0, err
	}
	defer rc.Close()
	rev, entries, err := parseKEV(rc)
	if err != nil {
		return "", 0, err
	}
	n, err := replaceFeed(ctx, db, "kev", rev, "kev_entries",
		[]string{"cve_id", "vendor", "product", "date_added", "due_date", "known_ransomware"},
		func(copyRow func(...any) error) (int, error) {
			for _, e := range entries {
				if err := copyRow(e.CVE, e.Vendor, e.Product, e.DateAdded, e.DueDate, e.Ransomware); err != nil {
					return 0, err
				}
			}
			return len(entries), nil
		})
	if err != nil {
		return "", 0, err
	}
	return rev, n, nil
}
