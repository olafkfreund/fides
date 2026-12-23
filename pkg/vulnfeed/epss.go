package vulnfeed

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// maxEPSSLine bounds the metadata line and every record, which are read and
// checked before being split into fields. Real rows are about 35 bytes.
const maxEPSSLine = 4096

// ErrTooManyBadRows fails an EPSS import with no good rows or over 1% bad ones.
var ErrTooManyBadRows = errors.New("vulnfeed: epss: no good rows or more than 1% bad rows")

// epssStream reads the gzip EPSS CSV in two phases over one reader chain:
// openEPSS reads line 1 (the revision) before anything is written, then rows
// streams the data. It never holds the file in memory, and every line is
// length-checked before it is split, so one malformed line cannot balloon.
type epssStream struct {
	gz             *gzip.Reader
	br             *bufio.Reader
	revision, date string
}

// readLine returns the next line without its line ending. A line longer than
// maxEPSSLine is an error; io.EOF means no more lines. Other errors (gzip
// checksum, truncation, ErrTooLarge) are returned as they are.
func (s *epssStream) readLine() (string, error) {
	line, err := s.br.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", fmt.Errorf("vulnfeed: epss: line longer than %d bytes", maxEPSSLine)
	case errors.Is(err, io.EOF) && len(line) > 0:
		err = nil // last line without a newline
	case err != nil:
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), err
}

// openEPSS reads the comment line
// "#model_version:<v>,score_date:<timestamp>" and leaves the reader at the
// CSV header. Both fields are required, exactly once each. The revision is
// the whole timestamp; the row date its first 10 characters. The timestamp
// format varies (+0000 and Z both seen).
func openEPSS(r io.Reader) (*epssStream, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("vulnfeed: epss: %w", err)
	}
	s := &epssStream{gz: gz, br: bufio.NewReaderSize(newCapReader(gz, epssMax), maxEPSSLine)}
	if err := s.readMeta(); err != nil {
		_ = gz.Close()
		return nil, err
	}
	return s, nil
}

func (s *epssStream) readMeta() error {
	line, err := s.readLine()
	if err != nil {
		return fmt.Errorf("vulnfeed: epss: read comment line: %w", err)
	}
	if !strings.HasPrefix(line, "#") {
		return errors.New("vulnfeed: epss: missing #model_version comment line")
	}
	seen := map[string]string{}
	for _, kv := range strings.Split(line[1:], ",") {
		k, v, _ := strings.Cut(kv, ":")
		if k != "model_version" && k != "score_date" {
			continue
		}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("vulnfeed: epss: duplicate %s in comment line", k)
		}
		seen[k] = v
	}
	if seen["model_version"] == "" {
		return errors.New("vulnfeed: epss: comment line has no model_version")
	}
	s.revision = seen["score_date"]
	if err := validRevision(s.revision); err != nil {
		return err
	}
	if len(s.revision) < 10 {
		return errors.New("vulnfeed: epss: bad score_date")
	}
	if _, err := time.Parse("2006-01-02", s.revision[:10]); err != nil {
		return errors.New("vulnfeed: epss: bad score_date")
	}
	s.date = s.revision[:10]
	return nil
}

func (s *epssStream) Close() error { return s.gz.Close() }

// rows checks the header and emits each good row. Any read error other than
// io.EOF (gzip checksum, truncation, ErrTooLarge, an over-long line) and any
// emit error is fatal and returned at once; only lines that read cleanly but
// fail validation count as bad. It reads to EOF so gzip verifies its
// checksum. Errors never echo row contents, because Run logs them.
func (s *epssStream) rows(emit func(cve string, score, pct float64) error) (good, bad int, err error) {
	head, err := s.readLine()
	if err != nil {
		return 0, 0, fmt.Errorf("vulnfeed: epss: read header: %w", err)
	}
	if head != "cve,epss,percentile" {
		return 0, 0, errors.New("vulnfeed: epss: unexpected CSV header (want cve,epss,percentile)")
	}
	for {
		line, err := s.readLine()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return good, bad, fmt.Errorf("vulnfeed: epss: %w", err)
		}
		if line == "" {
			continue
		}
		cve, score, pct, ok := epssRow(strings.SplitN(line, ",", 4))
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

// epssRow validates one data row. EPSS rows carry no quoting, so a plain
// comma split is exact; a quoted field fails the CVE pattern and is bad.
func epssRow(rec []string) (string, float64, float64, bool) {
	if len(rec) != 3 || !cveID.MatchString(rec[0]) {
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
	defer func() { _ = s.Close() }()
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
