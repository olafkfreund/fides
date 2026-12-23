package vulnfeed

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOSVOpenerCap(t *testing.T) {
	oldKEV, oldOSV := kevMax, osvMax
	t.Cleanup(func() { kevMax, osvMax = oldKEV, oldOSV })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 100))
	}))
	defer srv.Close()
	open := HTTPSOpener(srv.Client(), map[string]string{"osv-npm.zip": srv.URL})
	read := func() error {
		rc, err := open(context.Background(), "osv-npm.zip")
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		_, err = io.ReadAll(rc)
		return err
	}
	kevMax, osvMax = 10, 1000
	if err := read(); err != nil {
		t.Errorf("osv read limited by another feed's cap: %v", err)
	}
	osvMax = 50
	if err := read(); !errors.Is(err, ErrTooLarge) {
		t.Errorf("past osvMax: err = %v, want ErrTooLarge", err)
	}
}

func TestOSVUnknownEcosystem(t *testing.T) {
	open := func(context.Context, string) (io.ReadCloser, error) {
		t.Fatal("open called for an unknown ecosystem")
		return nil, nil
	}
	for _, e := range []string{"", "go", "Debian", "../Go"} {
		if _, _, err := ImportOSV(context.Background(), nil, open, e); err == nil {
			t.Errorf("ImportOSV(%q): want error", e)
		}
	}
}

// osvZip builds a dump from name/content pairs, in order.
func osvZip(t *testing.T, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		f, err := w.Create(files[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, files[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func importZip(t *testing.T, conn *sql.DB, ecosystem string, data []byte) (string, int, error) {
	t.Helper()
	return ImportOSV(context.Background(), conn, func(_ context.Context, name string) (io.ReadCloser, error) {
		if name != "osv-"+ecosystem+".zip" {
			t.Errorf("opened %q", name)
		}
		return io.NopCloser(bytes.NewReader(data)), nil
	}, ecosystem)
}

// osvDigest is every stored OSV row, in a stable order.
func osvDigest(t *testing.T, conn *sql.DB) string {
	t.Helper()
	var d string
	if err := conn.QueryRow(`SELECT coalesce((SELECT string_agg(a::text, '|' ORDER BY a.ecosystem, a.id) FROM osv_advisories a), '')
		|| '#' || coalesce((SELECT string_agg(f::text, '|' ORDER BY f::text) FROM osv_affected f), '')`).Scan(&d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestIntegrationImportOSV(t *testing.T) {
	conn := integrationDB(t)
	clean := func() {
		for _, q := range []string{`DELETE FROM osv_advisories`, `DELETE FROM vuln_feed_state WHERE feed LIKE 'osv:%'`} {
			if _, err := conn.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	clean()
	t.Cleanup(clean)

	first := `{"id":"GHSA-1","modified":"2025-01-02T00:00:00Z","published":"2025-01-01T00:00:00Z",
		"aliases":["CVE-2025-1"],"summary":"bad\u0000thing","database_specific":{"severity":"moderate"},
		"affected":[
		 {"package":{"ecosystem":"Go","name":"github.com/Acme/Lib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}],"versions":["1.0.0"]},
		 {"package":{"ecosystem":"npm","name":"lib"}},
		 {"package":{"ecosystem":"Go","name":""}}]}`
	second := `{"id":"GHSA-2","modified":"2025-01-02T00:00:00Z","withdrawn":"2025-02-01T00:00:00Z",
		"database_specific":{"severity":7},"affected":[{"package":{"ecosystem":"Go","name":"example.com/b"}}]}`
	dump := osvZip(t, "GHSA-1.json", first, "GHSA-2.json", second, "notes.txt", "not json",
		"dup.json", `{"id":"GHSA-2","modified":"2025-01-02T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"example.com/dup"}}]}`,
		"long.json", `{"id":"`+strings.Repeat("x", 129)+`","modified":"2025-01-02T00:00:00Z"}`)

	rev, n, err := importZip(t, conn, "Go", dump)
	if err != nil || n != 2 || len(rev) != 64 {
		t.Fatalf("import: rev=%q n=%d err=%v", rev, n, err)
	}
	if s := readState(t, conn, "osv:Go"); s.revision != rev || s.rows != 2 {
		t.Errorf("state = %+v", s)
	}
	var got string
	if err := conn.QueryRow(`SELECT string_agg(concat_ws(' ', id, ecosystem, aliases, summary, severity, coalesce(cvss::text, '-'),
		published IS NOT NULL, withdrawn IS NOT NULL), '; ' ORDER BY id) FROM osv_advisories`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "GHSA-1 Go {CVE-2025-1} badthing MEDIUM - t f; GHSA-2 Go {}  UNKNOWN - f t"; got != want {
		t.Errorf("advisories = %q, want %q", got, want)
	}
	if err := conn.QueryRow(`SELECT string_agg(concat_ws(' ', advisory_id, package_name, jsonb_typeof(ranges),
		jsonb_array_length(ranges), ranges #>> '{0,events,1,fixed}', versions), '; ' ORDER BY advisory_id) FROM osv_affected`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "GHSA-1 github.com/acme/lib array 1 1.2.3 {1.0.0}; GHSA-2 example.com/b array 0 {}"; got != want {
		t.Errorf("affected = %q, want %q", got, want)
	}

	if rev2, n, err := importZip(t, conn, "Go", dump); err != nil || n != 0 || rev2 != rev {
		t.Errorf("re-import: rev=%q n=%d err=%v", rev2, n, err)
	}

	// The same id in another ecosystem is a second advisory.
	npm := osvZip(t, "GHSA-1.json", first)
	if _, n, err := importZip(t, conn, "npm", npm); err != nil || n != 1 {
		t.Fatalf("npm import: n=%d err=%v", n, err)
	}

	// A changed dump replaces only its own ecosystem, and an oversized entry is skipped.
	old := osvEntryMax
	t.Cleanup(func() { osvEntryMax = old })
	osvEntryMax = 200
	changed := osvZip(t, "GHSA-3.json", `{"id":"GHSA-3","modified":"2025-03-01T00:00:00Z"}`,
		"big.json", `{"id":"GHSA-4","modified":"2025-03-01T00:00:00Z","summary":"`+strings.Repeat("y", 300)+`"}`)
	if _, n, err := importZip(t, conn, "Go", changed); err != nil || n != 1 {
		t.Fatalf("changed import: n=%d err=%v", n, err)
	}
	osvEntryMax = old
	if err := conn.QueryRow(`SELECT string_agg(ecosystem || ':' || id, ' ' ORDER BY ecosystem, id) FROM osv_advisories`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "Go:GHSA-3 npm:GHSA-1"; got != want {
		t.Errorf("after replace = %q, want %q", got, want)
	}
	if c := count(t, conn, "osv_affected"); c != 1 {
		t.Errorf("affected rows = %d, want npm's 1", c)
	}

	// Failures keep the old rows.
	before := osvDigest(t, conn)
	for name, data := range map[string][]byte{
		"bad json":    osvZip(t, "a.json", first, "b.json", "{"),
		"empty zip":   osvZip(t),
		"not a zip":   []byte("nope"),
		"no id":       osvZip(t, "a.json", `{"modified":"2025-01-02T00:00:00Z"}`),
		"no modified": osvZip(t, "a.json", `{"id":"GHSA-9"}`),
		"bad date":    osvZip(t, "a.json", `{"id":"GHSA-9","modified":"yesterday"}`),
	} {
		if _, _, err := importZip(t, conn, "Go", data); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	oldMax := osvMax
	t.Cleanup(func() { osvMax = oldMax })
	osvMax = 10
	if _, _, err := importZip(t, conn, "Go", dump); !errors.Is(err, ErrTooLarge) {
		t.Errorf("zip over cap: err = %v, want ErrTooLarge", err)
	}
	osvMax = oldMax
	release := holdLock(t, conn, "osv:Go")
	_, _, err = importZip(t, conn, "Go", dump)
	release()
	if !errors.Is(err, ErrBusy) {
		t.Errorf("held lock: err = %v, want ErrBusy", err)
	}
	if after := osvDigest(t, conn); after != before {
		t.Errorf("rows changed by a failed import:\n%s\n%s", before, after)
	}
}

func TestOSVImporters(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", ""},
		{" , ", ""},
		{"Go, npm,npm,bogus", "osv:Go osv:npm"},
		{"go,PyPI", "osv:PyPI"},
	} {
		t.Setenv("FIDES_VULN_FEED_ECOSYSTEMS", tc.env)
		var names []string
		for _, im := range OSVImporters() {
			names = append(names, im.Name)
		}
		if got := strings.Join(names, " "); got != tc.want {
			t.Errorf("OSVImporters(%q) = %q, want %q", tc.env, got, tc.want)
		}
	}
}
