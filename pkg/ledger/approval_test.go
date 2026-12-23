package ledger

import (
	"testing"
	"time"
)

func approvalChain(n int) []Approval {
	base := time.Date(2026, 12, 23, 10, 0, 0, 123000, time.UTC)
	out := make([]Approval, 0, n)
	prev := ""
	for i := 0; i < n; i++ {
		a := Approval{TrailID: "t", ApprovedBy: string(rune('a' + i)), ApproverKind: "session", Role: "approver",
			Action: "approve", ArtifactDigests: []string{"bb", "aa"}, CreatedAt: base.Add(time.Duration(i) * time.Microsecond), PrevHash: prev}
		a.EntryHash = ApprovalHash(a)
		prev = a.EntryHash
		out = append(out, a)
	}
	return out
}

func TestApprovalHashKnownAnswer(t *testing.T) {
	a := Approval{TrailID: "t", ApprovedBy: "alice", ApproverKind: "session", Role: "approver", Action: "approve",
		ArtifactDigests: []string{"bb", "aa"}, CreatedAt: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	want := hashFields("fides:approval:v1", "t", "alice", "session", "approver", "approve", "", "", "aa,bb",
		"2026-12-23T10:00:00.000000Z", "")
	if got := ApprovalHash(a); got != want {
		t.Fatalf("hash = %s, want %s", got, want)
	}
	a.ArtifactDigests = []string{"aa", "bb"}
	if ApprovalHash(a) != want {
		t.Fatal("digest order changed the hash")
	}
	if a.ArtifactDigests[0] != "aa" {
		t.Fatal("hash mutated the caller's slice")
	}
}

func TestVerifyApprovals(t *testing.T) {
	legacy := Approval{Legacy: true, ApprovedBy: "old"}
	ok := append([]Approval{legacy}, approvalChain(3)...)
	if n, err := VerifyApprovals(ok); err != nil || n != 1 {
		t.Fatalf("valid chain: n=%d err=%v", n, err)
	}
	cases := map[string]func([]Approval) []Approval{
		"changed field": func(c []Approval) []Approval { c[2].Reason = "x"; return c },
		"wrong prev":    func(c []Approval) []Approval { c[2].PrevHash = "00"; return c },
		"dropped entry": func(c []Approval) []Approval { return append(c[:2:2], c[3:]...) },
		"legacy after":  func(c []Approval) []Approval { return append(c, legacy) },
	}
	for name, mutate := range cases {
		c := mutate(append([]Approval(nil), ok...))
		if _, err := VerifyApprovals(c); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}
