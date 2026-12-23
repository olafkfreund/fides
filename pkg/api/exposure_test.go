package api

import "testing"

func TestExposureBelow(t *testing.T) {
	limit := semverOf("4.17.21")
	for _, c := range []struct {
		version          string
		keep, comparable bool
	}{
		{"4.17.20", true, true},
		{"v4.17.20", true, true},
		{"4.17.21", false, true},
		{"5.0.0", false, true},
		{"4.17.21-rc.1", true, true},
		{"1:2.3-4", true, false},
		{"", true, false},
	} {
		if keep, comparable := below(c.version, limit); keep != c.keep || comparable != c.comparable {
			t.Errorf("below(%q) = %v, %v; want %v, %v", c.version, keep, comparable, c.keep, c.comparable)
		}
	}
}
