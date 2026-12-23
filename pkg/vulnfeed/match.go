package vulnfeed

import (
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// Result is the outcome of matching a version against an advisory.
type Result int

const (
	NotAffected Result = iota
	Affected
	Unsupported
)

// Range is one OSV affected range.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Event is one OSV range event; exactly one field is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// canonical adds the "v" x/mod/semver requires; "" means not a valid version.
func canonical(v string) string {
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// evaluate follows the "Evaluation" pseudocode of the OSV schema:
//
//	IncludedInRange(v, range): if BeforeLimits(v, range), for evt in
//	sorted(range.events): introduced <= v sets affected; fixed <= v clears
//	it; last_affected < v clears it. BeforeLimits is true when there are no
//	limits or v < any limit ("*" is no cap).
//
// v is canonical. ok is false when an event version cannot be compared. next
// is the lowest fixed version above v, as written in the event.
func evaluate(v string, events []Event) (affected, ok bool, next string) {
	type step struct {
		at    string // canonical; "" is introduced "0", below every version
		event Event
	}
	var steps []step
	limited, belowLimit := false, false
	for _, e := range events {
		if e.Limit != "" {
			limited = true
			if e.Limit == "*" {
				belowLimit = true
				continue
			}
			l := canonical(e.Limit)
			if l == "" {
				return false, false, ""
			}
			belowLimit = belowLimit || semver.Compare(v, l) < 0
			continue
		}
		if e.Introduced == "0" {
			steps = append(steps, step{"", e})
			continue
		}
		at := canonical(e.Introduced + e.Fixed + e.LastAffected) // only one is set
		if at == "" {
			return false, false, ""
		}
		steps = append(steps, step{at, e})
	}
	// semver.Compare ranks the invalid "" below every valid version.
	slices.SortStableFunc(steps, func(a, b step) int { return semver.Compare(a.at, b.at) })
	nextAt := ""
	for _, s := range steps {
		c := semver.Compare(v, s.at)
		switch {
		case s.event.Introduced != "":
			affected = affected || c >= 0
		case s.event.Fixed != "":
			if c >= 0 {
				affected = false
			} else if nextAt == "" {
				next, nextAt = s.event.Fixed, s.at
			}
		default:
			if c > 0 {
				affected = false
			}
		}
	}
	return affected && (!limited || belowLimit), true, next
}

// Match reports whether version v is affected, and if so the lowest fixed
// version above v ("" when none is known). It never guesses an ordering it
// cannot do: that is Unsupported, not NotAffected.
func Match(ecosystem, v string, ranges []Range, versions []string) (Result, string) {
	cv := canonical(v)
	affected := slices.Contains(versions, v)
	var broken, unevaluated, evaluated bool
	fix := ""
	for _, r := range ranges {
		comparable := r.Type == "SEMVER" || r.Type == "ECOSYSTEM" &&
			(ecosystem == "Go" || ecosystem == "npm" || ecosystem == "crates.io")
		switch {
		case r.Type == "GIT":
		case !comparable:
			unevaluated = true
		case cv == "":
			broken = true
		default:
			in, ok, next := evaluate(cv, r.Events)
			if !ok {
				broken = true
				continue
			}
			evaluated = true
			affected = affected || in
			if next != "" && (fix == "" || semver.Compare(canonical(next), canonical(fix)) < 0) {
				fix = next
			}
		}
	}
	switch {
	case affected:
		return Affected, fix
	case broken, len(versions) == 0 && (unevaluated || !evaluated):
		return Unsupported, ""
	}
	return NotAffected, ""
}
