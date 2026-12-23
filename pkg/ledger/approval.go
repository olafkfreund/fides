package ledger

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// ApprovalTimeLayout is the fixed microsecond layout hashed for created_at.
// Postgres stores microseconds; RFC3339Nano would drop trailing zeros.
const ApprovalTimeLayout = "2006-01-02T15:04:05.000000Z"

// Approval is one entry of a trail's append-only approval chain (#571).
// Legacy marks a row recorded before the chain existed (no entry hash).
type Approval struct {
	TrailID, ApprovedBy, ApproverKind, Role, Action, Reason, DelegatedBy string
	ArtifactDigests                                                      []string
	CreatedAt                                                            time.Time
	PrevHash, EntryHash                                                  string
	Legacy                                                               bool
}

// ApprovalHash computes an approval entry's chained hash.
func ApprovalHash(a Approval) string {
	digests := slices.Clone(a.ArtifactDigests)
	slices.Sort(digests)
	return hashFields("fides:approval:v1", a.TrailID, a.ApprovedBy, a.ApproverKind, a.Role,
		a.Action, a.Reason, a.DelegatedBy, strings.Join(digests, ","),
		a.CreatedAt.UTC().Format(ApprovalTimeLayout), a.PrevHash)
}

// VerifyApprovals checks entries in chain order (created_at, id): legacy rows
// first, then one contiguous chain whose every hash recomputes. It returns the
// number of legacy rows.
func VerifyApprovals(entries []Approval) (int, error) {
	legacy, prev, chained := 0, "", false
	for i, e := range entries {
		if e.Legacy {
			if chained {
				return legacy, fmt.Errorf("approval %d is unchained after the chain started", i)
			}
			legacy++
			continue
		}
		chained = true
		if e.PrevHash != prev {
			return legacy, fmt.Errorf("approval %d does not link to the previous entry", i)
		}
		if ApprovalHash(e) != e.EntryHash {
			return legacy, fmt.Errorf("approval %d hash does not match its content", i)
		}
		prev = e.EntryHash
	}
	return legacy, nil
}
