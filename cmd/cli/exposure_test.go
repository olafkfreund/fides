package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExposureCommands(t *testing.T) {
	var got, sent []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path+"?"+r.URL.Query().Encode())
		body, _ := io.ReadAll(r.Body)
		sent = append(sent, r.Method+" "+string(body))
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
	const slas = "/api/v1/exposure/slas?"
	for _, c := range []struct {
		args       []string
		want, sent string
	}{
		{[]string{"--sla", "breached"}, "/api/v1/exposure?sla=breached", "GET "},
		{[]string{"slas"}, slas, "GET "},
		{[]string{"slas", "set", "--critical", "7", "--high", "30", "--medium", "0", "--low", "-1"}, slas,
			`PUT {"critical_days":7,"high_days":30,"low_days":-1,"medium_days":null}`},
	} {
		got, sent = nil, nil
		if _, err := runExposure(config, c.args); err != nil {
			t.Fatalf("%q: %v", c.args, err)
		}
		if len(got) != 1 || got[0] != c.want || sent[0] != c.sent {
			t.Errorf("%q sent %q %q, want %q %q", c.args, got, sent, c.want, c.sent)
		}
	}
	got = nil
	for _, args := range [][]string{{"slas", "set", "--critical", "7", "--high", "30", "--medium", "90"}, {"slas", "set"},
		{"slas", "nope"}, {"slas", "set", "--critical", "7", "--high", "30", "--medium", "90", "--low", "1", "extra"}, {"package"}, {"nope"}, {"coverage", "extra"}} {
		if _, err := runExposure(config, args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	if len(got) != 0 {
		t.Errorf("bad commands reached the server: %q", got)
	}
}
