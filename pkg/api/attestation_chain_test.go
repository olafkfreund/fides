package api

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

func setLedgerEnv(t *testing.T, value string, set bool) {
	t.Helper()
	t.Setenv("FIDES_LEDGER_EVIDENCE_V2", "")
	if !set {
		os.Unsetenv("FIDES_LEDGER_EVIDENCE_V2")
	} else {
		os.Setenv("FIDES_LEDGER_EVIDENCE_V2", value)
	}
}

func TestLedgerEvidenceV2Enabled(t *testing.T) {
	for _, tc := range []struct {
		value string
		set   bool
		want  bool
	}{
		{"", false, true}, {"true", true, true}, {"false", true, false},
		{"FALSE", true, true}, {"0", true, true}, {"no", true, true}, {"", true, true},
	} {
		setLedgerEnv(t, tc.value, tc.set)
		if got := LedgerEvidenceV2Enabled(); got != tc.want {
			t.Errorf("value %q (set %v) = %v, want %v", tc.value, tc.set, got, tc.want)
		}
	}
}

func TestWarnLedgerConfig(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, tc := range []struct {
		value string
		set   bool
		want  int
	}{{"false", true, 1}, {"", false, 0}, {"true", true, 0}} {
		buf.Reset()
		setLedgerEnv(t, tc.value, tc.set)
		WarnLedgerConfig()
		if got := strings.Count(buf.String(), "FIDES_LEDGER_EVIDENCE_V2=false"); got != tc.want {
			t.Errorf("value %q (set %v): %d warnings, want %d: %q", tc.value, tc.set, got, tc.want, buf.String())
		}
	}
}
