package vulnfeed

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

const kevFixture = "testdata/known_exploited_vulnerabilities.json"

func TestParseKEV(t *testing.T) {
	raw, err := os.ReadFile(kevFixture)
	if err != nil {
		t.Fatal(err)
	}
	catalog, entries, err := parseKEV(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if catalog != "2026.12.05" || len(entries) != 3 {
		t.Fatalf("catalog %q, %d entries", catalog, len(entries))
	}
	e := entries[0]
	if e.CVE != "CVE-2021-44228" || e.Vendor != "Apache" || e.Product != "Log4j2" || !e.Ransomware ||
		e.DateAdded == nil || e.DateAdded.Format("2006-01-02") != "2021-12-10" || e.DueDate == nil {
		t.Fatalf("entry 0: %+v", e)
	}
	if entries[1].DueDate != nil || entries[1].Ransomware {
		t.Fatalf("entry 1: empty dueDate must be NULL and Unknown not ransomware: %+v", entries[1])
	}

	t.Run("cap", func(t *testing.T) {
		old := kevMax
		t.Cleanup(func() { kevMax = old })
		kevMax = int64(len(raw))
		if _, _, err := parseKEV(bytes.NewReader(raw)); err != nil {
			t.Fatalf("exact cap: %v", err)
		}
		kevMax = int64(len(raw)) - 1
		if _, _, err := parseKEV(bytes.NewReader(raw)); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("cap-1: err %v, want ErrTooLarge", err)
		}
	})
	t.Run("trailing garbage", func(t *testing.T) {
		if _, _, err := parseKEV(bytes.NewReader(append(append([]byte{}, raw...), "garbage"...))); err == nil {
			t.Fatal("trailing garbage must fail")
		}
	})
	t.Run("whitespace past cap", func(t *testing.T) {
		old := kevMax
		t.Cleanup(func() { kevMax = old })
		kevMax = int64(len(raw)) + 10
		padded := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), 100)...)
		if _, _, err := parseKEV(bytes.NewReader(padded)); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err %v, want ErrTooLarge", err)
		}
	})
	t.Run("empty and bad revision", func(t *testing.T) {
		for _, doc := range []string{
			`{"catalogVersion":"x","vulnerabilities":[]}`,
			`{"catalogVersion":"","vulnerabilities":[{"cveID":"CVE-1-1"}]}`,
			`{"catalogVersion":"` + strings.Repeat("9", 129) + `","vulnerabilities":[{"cveID":"CVE-1-1"}]}`,
			// codex-diff r1 F1: an entry without a valid CVE must not replace the catalog.
			`{"catalogVersion":"x","vulnerabilities":[{}]}`,
			`{"catalogVersion":"x","vulnerabilities":[{"cveID":"CVE-2021-44228"},{"cveID":"  "}]}`,
			`{"catalogVersion":"x","vulnerabilities":[{"cveID":"not-a-cve"}]}`,
		} {
			if _, _, err := parseKEV(strings.NewReader(doc)); err == nil {
				t.Errorf("%.60s: want error", doc)
			}
		}
	})
}

const epssHeader = "#model_version:v2026.06.15,score_date:2026-12-23T12:00:20Z\ncve,epss,percentile\n"

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func goodRows(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "CVE-2024-%d,0.%05d,0.50000\n", 10000+i, i%100000)
	}
	return b.String()
}

func runEPSS(t *testing.T, file []byte, emit func(string, float64, float64) error) (string, string, int, int, error) {
	t.Helper()
	s, err := openEPSS(bytes.NewReader(file))
	if err != nil {
		return "", "", 0, 0, err
	}
	defer s.Close()
	if emit == nil {
		emit = func(string, float64, float64) error { return nil }
	}
	good, bad, err := s.rows(emit)
	return s.revision, s.date, good, bad, err
}

func TestParseEPSSHeader(t *testing.T) {
	for _, ts := range []string{"2026-12-05T00:00:00+0000", "2026-12-23T12:00:20Z"} {
		file := gz(t, "#model_version:v2025.03.14,score_date:"+ts+"\ncve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\n")
		var got []string
		rev, date, good, bad, err := runEPSS(t, file, func(c string, _, _ float64) error { got = append(got, c); return nil })
		if err != nil || rev != ts || date != ts[:10] || good != 1 || bad != 0 || len(got) != 1 || got[0] != "CVE-2021-44228" {
			t.Fatalf("%s: rev %q date %q good %d bad %d got %v err %v", ts, rev, date, good, bad, got, err)
		}
	}
	for _, head := range []string{
		"cve,epss,percentile\n",                    // no comment line
		"#model_version:v1\ncve,epss,percentile\n", // no score_date
		"#model_version:v1,score_date:nope\ncve,epss,percentile\n",
		// codex-diff r1 F3: model_version is required, duplicates are rejected.
		"#score_date:2026-12-23T00:00:00Z\ncve,epss,percentile\n",
		"#model_version:,score_date:2026-12-23T00:00:00Z\ncve,epss,percentile\n",
		"#model_version:v1,score_date:2026-12-23T00:00:00Z,score_date:2026-12-24T00:00:00Z\ncve,epss,percentile\n",
		"#model_version:v1,model_version:v2,score_date:2026-12-23T00:00:00Z\ncve,epss,percentile\n",
	} {
		if _, err := openEPSS(bytes.NewReader(gz(t, head))); err == nil {
			t.Errorf("%q: want error", head)
		}
	}
	if _, _, _, _, err := runEPSS(t, gz(t, "#model_version:v1,score_date:2026-12-23T00:00:00Z\ncve,score,pct\nCVE-1-1,0.1,0.1\n"), nil); err == nil {
		t.Error("wrong CSV header must fail")
	}
	// codex-diff r1 F4: one quoted field is not three header columns.
	if _, _, _, _, err := runEPSS(t, gz(t, "#model_version:v1,score_date:2026-12-23T00:00:00Z\n\"cve,epss,percentile\"\nCVE-2021-44228,0.1,0.1\n"), nil); err == nil {
		t.Error("quoted single-field header must fail")
	}
	// codex-diff r1 F5: a rejected header is not echoed into the error (and so the log).
	_, _, _, _, err := runEPSS(t, gz(t, "#model_version:v1,score_date:2026-12-23T00:00:00Z\nCVE-2021-44228,0.94358,0.99957\n"), nil)
	if err == nil || strings.Contains(err.Error(), "CVE-2021-44228") {
		t.Errorf("missing header: err %v must fail without echoing the record", err)
	}
}

// codex-diff r1 F2: an over-long metadata line or record fails before it is
// split into fields, so a malformed file cannot balloon memory.
func TestParseEPSSLongLines(t *testing.T) {
	long := strings.Repeat(",", maxEPSSLine+10)
	if _, err := openEPSS(bytes.NewReader(gz(t, "#model_version:v1,score_date:2026-12-23T00:00:00Z"+long+"\ncve,epss,percentile\n"))); err == nil {
		t.Error("over-long metadata line must fail")
	}
	_, _, _, _, err := runEPSS(t, gz(t, epssHeader+goodRows(200)+"CVE-2024-1"+long+"\n"+goodRows(10)), nil)
	if err == nil || errors.Is(err, ErrTooManyBadRows) {
		t.Errorf("over-long record: err %v, want a fatal error", err)
	}
}

func TestParseEPSSBadRows(t *testing.T) {
	if _, _, good, bad, err := runEPSS(t, gz(t, epssHeader+goodRows(99)+"CVE-2024-1,NaN,0.5\n"), nil); err != nil || good != 99 || bad != 1 {
		t.Fatalf("1 bad in 100: good %d bad %d err %v", good, bad, err)
	}
	for _, badLine := range []string{"CVE-2024-1,0.5\n", "CVE-2024-1,NaN,0.5\n", "CVE-2024-1,1.5,0.5\n", "CVE-2024-1,-0.1,0.5\n", ",0.5,0.5\n", "CVE-2024-1,0.5,abc\n"} {
		_, _, good, bad, err := runEPSS(t, gz(t, epssHeader+goodRows(98)+badLine+badLine), nil)
		if !errors.Is(err, ErrTooManyBadRows) || good != 98 || bad != 2 {
			t.Errorf("%q x2 in 100: good %d bad %d err %v, want ErrTooManyBadRows", badLine, good, bad, err)
		}
	}
}

func TestParseEPSSFatal(t *testing.T) {
	full := gz(t, epssHeader+goodRows(50)+goodRows(5000))
	corrupt := append([]byte{}, full...)
	corrupt[len(corrupt)-5] ^= 0xff // CRC32 in the gzip trailer

	cases := map[string]struct {
		file []byte
		emit func(string, float64, float64) error
		cap  int64
	}{
		"truncated": {file: full[:len(full)/2]},
		"checksum":  {file: corrupt},
		"cap":       {file: full, cap: int64(len(epssHeader) + 100*31)},
		"emit": {file: full, emit: func() func(string, float64, float64) error {
			n := 0
			return func(string, float64, float64) error {
				n++
				if n > 50 {
					return errors.New("copy failed")
				}
				return nil
			}
		}()},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if c.cap > 0 {
				old := epssMax
				epssMax = c.cap
				t.Cleanup(func() { epssMax = old })
			}
			emitted := 0
			emit := func(cve string, s, p float64) error {
				emitted++
				if c.emit != nil {
					return c.emit(cve, s, p)
				}
				return nil
			}
			_, _, _, _, err := runEPSS(t, c.file, emit)
			if err == nil || errors.Is(err, ErrTooManyBadRows) {
				t.Fatalf("err %v, want a fatal stream error", err)
			}
			if emitted < 50 {
				t.Fatalf("only %d rows emitted before the failure; the case must fail mid-stream", emitted)
			}
		})
	}
}

func TestParseEPSSEmpty(t *testing.T) {
	if _, _, _, _, err := runEPSS(t, gz(t, epssHeader), nil); !errors.Is(err, ErrTooManyBadRows) {
		t.Fatalf("header only: err %v, want ErrTooManyBadRows", err)
	}
}
