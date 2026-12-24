package api

import (
	"strings"
	"testing"
	"time"
)

const snykFixture = `version: v1.25.0
ignore:
  SNYK-B:
    - 'a > b':
        reason: not reachable
        expires: '2030-01-02T03:04:05.000Z'
  SNYK-A:
    - '*':
        reason: accepted
        expires: 2030-01-01T00:00:00.000Z
  SNYK-NOEXPIRY:
    - '*':
        reason: forever
  SNYK-PAST:
    - '*':
        reason: old
        expires: '2020-01-01T00:00:00Z'
  SNYK-BADDATE:
    - '*':
        reason: bad
        expires: 2030-01-01
  SNYK-NOREASON:
    - '*':
        expires: '2030-01-01T00:00:00Z'
  "SNYK-NUL":
    - '*':
        reason: "a\0b"
        expires: '2030-01-01T00:00:00Z'
patch: {}
`

func TestParseSnykIgnores(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	long := "  " + strings.Repeat("x", 129) + ":\n    - '*':\n        reason: r\n        expires: '2030-01-01T00:00:00Z'\n"
	rows, skipped, warnings, err := parseSnykIgnores([]byte(strings.Replace(snykFixture, "patch: {}", long, 1)), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ID != "SNYK-A" || rows[0].Reason != "accepted" || rows[0].Expires.Year() != 2030 ||
		rows[1].ID != "SNYK-B" || rows[1].Reason != "[path: a > b] not reachable" {
		t.Fatalf("rows = %+v", rows)
	}
	got := map[string]string{}
	for _, s := range skipped {
		got[s.ID] = s.Reason
	}
	for _, id := range []string{"SNYK-NOEXPIRY", "SNYK-PAST", "SNYK-BADDATE", "SNYK-NOREASON", "SNYK-NUL", strings.Repeat("x", 129)} {
		if got[id] == "" {
			t.Errorf("%s not skipped: %+v", id, skipped)
		}
	}
	if len(skipped) != 6 || len(warnings) != 1 || !strings.Contains(warnings[0], "SNYK-B") {
		t.Errorf("skipped = %+v, warnings = %q", skipped, warnings)
	}
	if _, _, _, err := parseSnykIgnores([]byte("ignore: [1"), now); err == nil {
		t.Error("invalid YAML accepted")
	}
}
