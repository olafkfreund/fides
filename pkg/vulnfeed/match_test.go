package vulnfeed

import "testing"

func rng(typ string, events ...Event) Range { return Range{Type: typ, Events: events} }
func intro(v string) Event                  { return Event{Introduced: v} }
func fixed(v string) Event                  { return Event{Fixed: v} }
func last(v string) Event                   { return Event{LastAffected: v} }
func limit(v string) Event                  { return Event{Limit: v} }

func TestMatch(t *testing.T) {
	basic := []Range{rng("SEMVER", intro("0"), fixed("1.2.3"))}
	two := []Range{rng("SEMVER", intro("1.0.0"), fixed("1.1.0")), rng("SEMVER", intro("2.0.0"), fixed("2.0.5"))}
	adjacent := []Range{rng("SEMVER", intro("1.0.0"), fixed("2.0.0"), intro("2.0.0"), fixed("3.0.0"))}
	lastAff := []Range{rng("SEMVER", intro("1.0.0"), last("3.0.0"))}
	lim := []Range{rng("SEMVER", intro("1.0.0"), limit("2.0.0"))}
	lims := []Range{rng("SEMVER", intro("1.0.0"), limit("2.0.0"), limit("3.0.0"))}
	star := []Range{rng("SEMVER", intro("1.0.0"), limit("*"))}
	shuffled := []Range{rng("SEMVER", fixed("3.0.0"), intro("2.0.0"), fixed("1.5.0"), intro("1.0.0"))}
	pypi := []Range{rng("ECOSYSTEM", intro("0"), fixed("2.0"))}
	for _, tc := range []struct {
		name, eco, v string
		ranges       []Range
		versions     []string
		want         Result
		fix          string
	}{
		{"below fixed", "npm", "1.2.2", basic, nil, Affected, "1.2.3"},
		{"at fixed", "npm", "1.2.3", basic, nil, NotAffected, ""},
		{"low", "npm", "0.0.1", basic, nil, Affected, "1.2.3"},
		{"lowest prerelease", "npm", "0.0.0-alpha", basic, nil, Affected, "1.2.3"},
		{"first range", "Go", "1.0.5", two, nil, Affected, "1.1.0"},
		{"between ranges", "Go", "1.5.0", two, nil, NotAffected, ""},
		{"second range", "Go", "2.0.4", two, nil, Affected, "2.0.5"},
		{"adjacent events", "Go", "2.0.0", adjacent, nil, Affected, "3.0.0"},
		{"at last_affected", "npm", "3.0.0", lastAff, nil, Affected, ""},
		{"past last_affected", "npm", "3.0.1", lastAff, nil, NotAffected, ""},
		{"prerelease of fixed", "npm", "1.2.3-rc1", basic, nil, Affected, "1.2.3"},
		{"go with v", "Go", "v1.2.2", basic, nil, Affected, "1.2.3"},
		{"go incompatible", "Go", "v1.2.2+incompatible", basic, nil, Affected, "1.2.3"},
		{"go incompatible fixed", "Go", "1.2.3+incompatible", basic, nil, NotAffected, ""},
		{"shorthand", "Go", "1.2", basic, nil, Affected, "1.2.3"},
		{"below limit", "Go", "1.5.0", lim, nil, Affected, ""},
		{"at limit", "Go", "2.0.0", lim, nil, NotAffected, ""},
		{"below second limit", "Go", "2.5.0", lims, nil, Affected, ""},
		{"above both limits", "Go", "3.0.0", lims, nil, NotAffected, ""},
		{"star limit", "Go", "9.0.0", star, nil, Affected, ""},
		{"unordered first", "npm", "1.2.0", shuffled, nil, Affected, "1.5.0"},
		{"unordered gap", "npm", "1.7.0", shuffled, nil, NotAffected, ""},
		{"unordered second", "npm", "2.5.0", shuffled, nil, Affected, "3.0.0"},
		{"pypi listed", "PyPI", "1.0", pypi, []string{"1.0"}, Affected, ""},
		{"listed with semver fix", "npm", "1.0.0", basic, []string{"1.0.0"}, Affected, "1.2.3"},
		{"pypi range no list", "PyPI", "1.0", pypi, nil, Unsupported, ""},
		{"pypi list without v", "PyPI", "3.0", pypi, []string{"1.0"}, NotAffected, ""},
		{"npm invalid", "npm", "01.2.3", basic, nil, Unsupported, ""},
		{"four parts", "npm", "1.2.3.4", basic, nil, Unsupported, ""},
		{"invalid with list", "npm", "banana", basic, []string{"1.0.0"}, Unsupported, ""},
		{"invalid but listed", "npm", "banana", basic, []string{"banana"}, Affected, ""},
		{"invalid event", "npm", "1.0.0", []Range{rng("SEMVER", intro("0"), fixed("x.y"))}, []string{"2.0.0"}, Unsupported, ""},
		{"invalid limit", "npm", "1.0.0", []Range{rng("SEMVER", intro("0"), limit("x"))}, nil, Unsupported, ""},
		{"empty event", "npm", "1.0.0", []Range{rng("SEMVER", Event{})}, nil, Unsupported, ""},
		{"not affected plus unevaluated", "PyPI", "5.0.0", []Range{basic[0], pypi[0]}, nil, Unsupported, ""},
		{"affected beats unevaluated", "PyPI", "1.0.0", []Range{basic[0], pypi[0]}, nil, Affected, "1.2.3"},
		{"git only", "Go", "1.0.0", []Range{rng("GIT", intro("0"))}, nil, Unsupported, ""},
		{"git only with list", "Go", "1.0.0", []Range{rng("GIT", intro("0"))}, []string{"2.0.0"}, NotAffected, ""},
		{"git ignored", "Go", "5.0.0", []Range{basic[0], rng("GIT", intro("abc"))}, nil, NotAffected, ""},
		{"nothing", "Go", "1.0.0", nil, nil, Unsupported, ""},
		{"unknown type", "Go", "1.0.0", []Range{rng("WHAT", intro("0"))}, nil, Unsupported, ""},
		{"ecosystem crates", "crates.io", "1.0.0", pypi, nil, Affected, "2.0"},
	} {
		got, fix := Match(tc.eco, tc.v, tc.ranges, tc.versions)
		if got != tc.want || fix != tc.fix {
			t.Errorf("%s: Match(%s, %q) = %d %q, want %d %q", tc.name, tc.eco, tc.v, got, fix, tc.want, tc.fix)
		}
	}
}
