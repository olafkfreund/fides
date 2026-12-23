package vulnfeed

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDirOpener(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "passwd"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, err := DirOpener(dir)(context.Background(), "../etc/passwd")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer rc.Close()
	got, _ := io.ReadAll(rc)
	if string(got) != "fixture" {
		t.Fatalf("read %q, want the fixture inside the dir", got)
	}
}

type stubTransport struct {
	reqs   []*http.Request
	status int
	body   []byte
}

func (s *stubTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.reqs = append(s.reqs, r)
	return &http.Response{StatusCode: s.status, Body: io.NopCloser(bytes.NewReader(s.body)), Header: http.Header{}, Request: r}, nil
}

func TestHTTPSOpener(t *testing.T) {
	// Literal URLs, not DefaultURLs[name]: a wrong host or path in the map must fail.
	want := map[string]string{
		KEVFile:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EPSSFile: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
	}
	for name, url := range want {
		st := &stubTransport{status: 200, body: []byte("ok")}
		rc, err := HTTPSOpener(&http.Client{Transport: st}, DefaultURLs)(context.Background(), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || string(got) != "ok" {
			t.Fatalf("%s: body %q err %v", name, got, err)
		}
		if len(st.reqs) != 1 || st.reqs[0].Method != http.MethodGet || st.reqs[0].URL.String() != url {
			t.Fatalf("%s: requests %v, want one GET %s", name, st.reqs, url)
		}
	}

	st := &stubTransport{status: 404}
	if _, err := HTTPSOpener(&http.Client{Transport: st}, DefaultURLs)(context.Background(), KEVFile); err == nil {
		t.Fatal("404 must be an error")
	}
	if _, err := HTTPSOpener(&http.Client{Transport: st}, DefaultURLs)(context.Background(), "other.json"); err == nil {
		t.Fatal("unknown name must be an error")
	}
	if _, err := HTTPSOpener(&http.Client{Transport: st}, map[string]string{KEVFile: "http://example.com/x"})(context.Background(), KEVFile); err == nil {
		t.Fatal("non-https URL must be an error")
	}

	old := kevMax
	kevMax = 4
	t.Cleanup(func() { kevMax = old })
	st = &stubTransport{status: 200, body: []byte("12345")}
	rc, err := HTTPSOpener(&http.Client{Transport: st}, DefaultURLs)(context.Background(), KEVFile)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := io.ReadAll(rc); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over-cap body: err %v, want ErrTooLarge", err)
	}
}

func TestFromEnv(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		mode, dir, interval string
		ok                  bool
		every               time.Duration
	}{
		{"", "", "", false, 24 * time.Hour},
		{"off", dir, "", false, 24 * time.Hour},
		{"bogus", dir, "", false, 24 * time.Hour},
		{"import", "", "", false, 24 * time.Hour},
		{"import", dir, "2h", true, 2 * time.Hour},
		{"download", "", "nonsense", true, 24 * time.Hour},
		{"download", "", "-1h", true, 24 * time.Hour},
	}
	for _, c := range cases {
		t.Setenv("FIDES_VULN_FEEDS", c.mode)
		t.Setenv("FIDES_VULN_FEEDS_DIR", c.dir)
		t.Setenv("FIDES_VULN_FEEDS_INTERVAL", c.interval)
		open, every, ok := FromEnv()
		if ok != c.ok || (ok && open == nil) || every != c.every {
			t.Errorf("mode=%q dir=%q interval=%q: ok=%v every=%v, want ok=%v every=%v",
				c.mode, c.dir, c.interval, ok, every, c.ok, c.every)
		}
		if !ok && open != nil {
			t.Errorf("mode=%q: disabled config returned an opener", c.mode)
		}
	}
}
