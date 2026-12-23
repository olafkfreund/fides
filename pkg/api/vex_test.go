package api

import (
	"strings"
	"testing"
)

func TestOpenVEXDigest(t *testing.T) {
	hex := strings.Repeat("Ab", 32)
	want := strings.ToLower(hex)
	for in, out := range map[string]string{
		"pkg:oci/app@sha256:" + hex:                         want,
		"pkg:oci/app@sha256%3A" + hex + "?repository_url=r": want,
		"registry/app@SHA256%3a" + hex + "#path":            want,
		"pkg:oci/app@sha256:" + hex + "0":                   "",
		"pkg:oci/app@sha256:" + hex[:63]:                    "",
		"sha256:" + hex:                                     "",
		"pkg:npm/lodash@4.17.20":                            "",
	} {
		if got := openVEXDigest(in); got != out {
			t.Errorf("openVEXDigest(%q) = %q, want %q", in, got, out)
		}
	}
}
