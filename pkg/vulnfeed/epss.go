package vulnfeed

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ErrTooManyBadRows fails an EPSS import with no good rows or over 1% bad ones.
var ErrTooManyBadRows = errors.New("vulnfeed: epss: no good rows or more than 1% bad rows")

// epssStream reads the gzip EPSS CSV in two phases over one reader chain:
// openEPSS reads line 1 (the revision) before anything is written, then rows
// streams the data. It never holds the file in memory.
type epssStream struct {
	gz             *gzip.Reader
	br             *bufio.Reader
	revision, date string
}

// openEPSS reads the comment line
// "#model_version:<v>,score_date:<timestamp>" and leaves the reader at the
// CSV header. The revision is the whole timestamp; the row date its first 10
// characters. The timestamp format varies (+0000 and Z both seen).
func openEPSS(r io.Reader) (*epssStream, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("vulnfeed: epss: %w", err)
	}
	s := &epssStream{gz: gz, br: bufio.NewReader(newCapReader(gz, epssMax))}
	line, err := s.br.ReadString('\n')
	if err != nil {
		gz.Close()
		return nil, fmt.Errorf("vulnfeed: epss: read comment line: %w", err)
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "#") {
		gz.Close()
		return nil, errors.New("vulnfeed: epss: missing #model_version comment line")
	}
	for _, kv := range strings.Split(line[1:], ",") {
		if v, ok := strings.CutPrefix(kv, "score_date:"); ok {
			s.revision = v
		}
	}
	if err := validRevision(s.revision); err != nil {
		gz.Close()
		return nil, err
	}
	if len(s.revision) < 10 {
		gz.Close()
		return nil, fmt.Errorf("vulnfeed: epss: bad score_date %q", s.revision)
	}
	if _, err := time.Parse("2006-01-02", s.revision[:10]); err != nil {
		gz.Close()
		return nil, fmt.Errorf("vulnfeed: epss: bad score_date %q", s.revision)
	}
	s.date = s.revision[:10]
	return s, nil
}

func (s *epssStream) Close() error { return s.gz.Close() }

// rows checks the header and emits each good row. Any read error other than
// io.EOF (gzip checksum, truncation, ErrTooLarge, CSV syntax) and any emit
// error is fatal and returned at once; only rows that read cleanly but fail
// validation count as bad. It reads to EOF so gzip verifies its checksum.
func (s *epssStream) rows(emit func(cve string, score, pct float64) error) (good, bad int, err error) {
	cr := csv.NewReader(s.br)
	cr.ReuseRecord = true
	cr.FieldsPerRecord = -1
	head, err := cr.Read()
	if err != nil {
		return 0, 0, fmt.Errorf("vulnfeed: epss: read header: %w", err)
	}
	if strings.Join(head, ",") != "cve,epss,percentile" {
		return 0, 0, fmt.Errorf("vulnfeed: epss: unexpected header %q", strings.Join(head, ","))
	}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return good, bad, fmt.Errorf("vulnfeed: epss: %w", err)
		}
		cve, score, pct, ok := epssRow(rec)
		if !ok {
			bad++
			continue
		}
		if err := emit(cve, score, pct); err != nil {
			return good, bad, err
		}
		good++
	}
	if good == 0 || bad*100 > good+bad {
		return good, bad, fmt.Errorf("%w (%d good, %d bad)", ErrTooManyBadRows, good, bad)
	}
	return good, bad, nil
}

func epssRow(rec []string) (string, float64, float64, bool) {
	if len(rec) != 3 || rec[0] == "" || len(rec[0]) > 32 {
		return "", 0, 0, false
	}
	score, err1 := strconv.ParseFloat(rec[1], 64)
	pct, err2 := strconv.ParseFloat(rec[2], 64)
	// Written as v >= 0 && v <= 1 so NaN (for which every comparison is false) is bad.
	if err1 != nil || err2 != nil || !(score >= 0 && score <= 1) || !(pct >= 0 && pct <= 1) {
		return "", 0, 0, false
	}
	return rec[0], score, pct, true
}

// ImportEPSS loads the FIRST EPSS scores. It writes nothing when the
// score_date is already stored.
func ImportEPSS(ctx context.Context, db *sql.DB, open Opener) (string, int, error) {
	rc, err := open(ctx, EPSSFile)
	if err != nil {
		return "", 0, err
	}
	defer rc.Close()
	s, err := openEPSS(rc)
	if err != nil {
		return "", 0, err
	}
	defer s.Close()
	n, err := replaceFeed(ctx, db, "epss", s.revision, "epss_scores",
		[]string{"cve_id", "score", "percentile", "score_date"},
		func(copyRow func(...any) error) (int, error) {
			good, _, err := s.rows(func(cve string, score, pct float64) error {
				return copyRow(cve, score, pct, s.date)
			})
			return good, err
		})
	if err != nil {
		return "", 0, err
	}
	return s.revision, n, nil
}
