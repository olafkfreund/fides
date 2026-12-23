package api

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFindingRowsMergeDuplicates(t *testing.T) {
	rows, err := findingRows(`{"vulnerabilities":[
		{"id":"CVE-2024-1","package":"a","severity":"low","cvss":2,"aliases":["GHSA-b"]},
		{"id":"CVE-2024-1","package":"a","severity":"CRITICAL","cvss":9.8,"aliases":["GHSA-a","GHSA-b"],"fixed":"2.0","installed":"1.0","rule":"r1"},
		{"id":"CVE-2024-1","package":"a","severity":"medium","fixed":"3.0"},
		{"id":"","severity":"high"}]}`)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %+v, err = %v", rows, err)
	}
	r := rows[0]
	if r.Severity != "CRITICAL" || r.CVSS == nil || *r.CVSS != 9.8 || r.Fixed != "2.0" || r.Installed != "1.0" || r.Rule != "r1" ||
		!reflect.DeepEqual(r.Aliases, []string{"GHSA-a", "GHSA-b"}) {
		t.Fatalf("merged = %+v", r)
	}
}

func TestFindingRowsSorted(t *testing.T) {
	a, _ := findingRows(`{"vulnerabilities":[{"id":"B"},{"id":"A","purl":"pkg:2"},{"id":"A","purl":"pkg:1","package":"z"},{"id":"A","purl":"pkg:1","package":"a"}]}`)
	var got []string
	for _, r := range a {
		got = append(got, r.ID+"|"+r.PURL+"|"+r.Package)
	}
	want := []string{"A|pkg:1|a", "A|pkg:1|z", "A|pkg:2|", "B||"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %v", got)
	}
}

func TestFindingRowsClamp(t *testing.T) {
	long := strings.Repeat("é", 300)
	rows, err := findingRows(`{"vulnerabilities":[{"id":"` + long + `1","cvss":1000},{"id":"` + long + `2","cvss":-1}]}`)
	if err != nil || len(rows) != 2 || rows[0].ID == rows[1].ID {
		t.Fatalf("rows = %+v, err = %v", rows, err)
	}
	for _, r := range rows {
		if len(r.ID) > 128 || !utf8.ValidString(r.ID) || r.CVSS != nil || r.Severity != "UNKNOWN" {
			t.Fatalf("row = %+v", r)
		}
	}
}

func TestFindingRowsDecodeError(t *testing.T) {
	rows, err := findingRows(`{"vulnerabilities":"nope"}`)
	if err == nil || len(rows) != 0 {
		t.Fatalf("rows = %+v, err = %v", rows, err)
	}
}
