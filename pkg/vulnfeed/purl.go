package vulnfeed

import (
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
)

// pep503 is the separator run PEP 503 collapses to one "-".
var pep503 = regexp.MustCompile(`[-_.]+`)

// NormalizeName is the stored form of a package name. It is applied both at
// import and at lookup, so the two sides always agree.
func NormalizeName(ecosystem, name string) string {
	switch ecosystem {
	case "Go", "NuGet", "Packagist":
		return strings.ToLower(name)
	case "PyPI":
		return pep503.ReplaceAllString(strings.ToLower(name), "-")
	}
	return name
}

var purlEcosystems = map[string]string{
	"golang": "Go", "npm": "npm", "pypi": "PyPI", "maven": "Maven", "cargo": "crates.io",
	"gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist",
}

// Coordinates maps a package URL to OSV coordinates. ok is false for an
// unmapped type, a parse error, a missing version or a missing namespace where
// the ecosystem needs one. Qualifiers and subpath are ignored.
func Coordinates(purl string) (ecosystem, name, version string, ok bool) {
	p, err := packageurl.FromString(purl)
	if err != nil {
		return "", "", "", false
	}
	eco, known := purlEcosystems[p.Type]
	if !known || p.Version == "" {
		return "", "", "", false
	}
	name = p.Name
	switch eco {
	case "Go", "npm":
		if p.Namespace != "" {
			name = p.Namespace + "/" + name
		}
	case "Maven", "Packagist":
		if p.Namespace == "" {
			return "", "", "", false
		}
		sep := ":"
		if eco == "Packagist" {
			sep = "/"
		}
		name = p.Namespace + sep + name
	}
	return eco, NormalizeName(eco, name), p.Version, true
}
