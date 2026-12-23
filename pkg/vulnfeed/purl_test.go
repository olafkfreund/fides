package vulnfeed

import "testing"

func TestCoordinates(t *testing.T) {
	for _, tc := range []struct{ purl, eco, name, version string }{
		{"pkg:golang/github.com/Masterminds/semver/v3@v3.1.0", "Go", "github.com/masterminds/semver/v3", "v3.1.0"},
		{"pkg:golang/stdlib@1.21.0", "Go", "stdlib", "1.21.0"},
		{"pkg:npm/%40angular/core@1.0.0", "npm", "@angular/core", "1.0.0"},
		{"pkg:npm/JSONStream@1.3.5", "npm", "JSONStream", "1.3.5"},
		{"pkg:pypi/Foo_Bar@1.0", "PyPI", "foo-bar", "1.0"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		{"pkg:cargo/serde@1.0.0#src/lib.rs", "crates.io", "serde", "1.0.0"},
		{"pkg:gem/Rails@7.0.0", "RubyGems", "Rails", "7.0.0"},
		{"pkg:nuget/Newtonsoft.Json@13.0.1", "NuGet", "newtonsoft.json", "13.0.1"},
		{"pkg:composer/Monolog/Monolog@2.0.0", "Packagist", "monolog/monolog", "2.0.0"},
	} {
		eco, name, version, ok := Coordinates(tc.purl)
		if !ok || eco != tc.eco || name != tc.name || version != tc.version {
			t.Errorf("Coordinates(%q) = %q %q %q %v, want %q %q %q true", tc.purl, eco, name, version, ok, tc.eco, tc.name, tc.version)
		}
	}
	for _, purl := range []string{
		"pkg:deb/debian/curl@7.0.0",
		"pkg:npm/lodash",
		"pkg:maven/log4j-core@2.14.1",
		"pkg:composer/monolog@2.0.0",
		"not a purl",
		"",
	} {
		if eco, name, version, ok := Coordinates(purl); ok || eco != "" || name != "" || version != "" {
			t.Errorf("Coordinates(%q) = %q %q %q %v, want not ok", purl, eco, name, version, ok)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	for _, tc := range []struct{ eco, in, want string }{
		{"Go", "github.com/Masterminds/semver/v3", "github.com/masterminds/semver/v3"},
		{"NuGet", "Newtonsoft.Json", "newtonsoft.json"},
		{"Packagist", "Monolog/Monolog", "monolog/monolog"},
		{"PyPI", "Foo_Bar", "foo-bar"},
		{"PyPI", "a..b", "a-b"},
		{"PyPI", "a-_.b", "a-b"},
		{"npm", "JSONStream", "JSONStream"},
		{"Maven", "org.X:Y_z", "org.X:Y_z"},
	} {
		if got := NormalizeName(tc.eco, tc.in); got != tc.want {
			t.Errorf("NormalizeName(%q, %q) = %q, want %q", tc.eco, tc.in, got, tc.want)
		}
	}
}
