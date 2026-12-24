package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExposureCommands(t *testing.T) {
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path+"?"+r.URL.Query().Encode())
		_, _ = io.WriteString(w, "[]")
	}))
	defer server.Close()
	config := CLIConfig{ServerURL: server.URL}

	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "/api/v1/exposure?"},
		{[]string{"--severity", "critical", "--kev", "true", "--fixable", "false", "--environment", "e1", "--tier", "production", "--running", "true", "--vuln", "CVE-1"},
			"/api/v1/exposure?environment=e1&fixable=false&kev=true&running=true&severity=critical&tier=production&vuln=CVE-1"},
		{[]string{"--accepted", "false"}, "/api/v1/exposure?accepted=false"},
		{[]string{"coverage"}, "/api/v1/exposure/coverage?"},
		{[]string{"package", "--purl", "pkg:npm/@scope/a", "--below", "1.2.3"}, "/api/v1/exposure/packages?below=1.2.3&purl=pkg%3Anpm%2F%40scope%2Fa"},
	} {
		got = nil
		if _, err := runExposure(config, c.args); err != nil {
			t.Fatalf("%q: %v", c.args, err)
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%q requested %q, want %q", c.args, got, c.want)
		}
	}
	got = nil
	for _, args := range [][]string{{"package"}, {"nope"}, {"coverage", "extra"}} {
		if _, err := runExposure(config, args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	if len(got) != 0 {
		t.Errorf("bad commands reached the server: %q", got)
	}
}
