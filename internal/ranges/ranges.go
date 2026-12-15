// Package ranges says whether the version range one package declares for
// another allows a version, so the fix plan can tell an upgrade that stands
// on its own from one another package holds back.
package ranges

import (
	"regexp"
	"strings"

	"github.com/jsnjack/vsec/internal/inventory"

	"github.com/Masterminds/semver/v3"
	pep440 "github.com/aquasecurity/go-pep440-version"
)

// Any is the range that allows every version.
const Any = "*"

// npmAlias is the start of an aliased npm requirement: npm:glob@^9.
var npmAlias = regexp.MustCompile(`^npm:@?[^@]+@`)

// Allows reports whether the range requires, as a package of ecosystem writes
// it, allows version. known is false when it cannot tell: no range, one that
// is an address or a tag such as latest, or an ecosystem it does not read.
func Allows(ecosystem, requires, version string) (allows, known bool) {
	requires = strings.TrimSpace(requires)
	switch requires {
	case "":
		return false, false
	case Any:
		return true, true
	}
	switch ecosystem {
	case inventory.Python:
		v, err := pep440.Parse(version)
		if err != nil {
			return false, false
		}
		s, err := pep440.NewSpecifiers(requires, pep440.WithPreRelease(true))
		if err != nil {
			return false, false
		}
		return s.Check(v), true
	case inventory.NPM:
		v, err := semver.NewVersion(version)
		if err != nil {
			return false, false
		}
		c, err := semver.NewConstraint(npmAlias.ReplaceAllString(requires, ""))
		if err != nil {
			return false, false
		}
		return c.Check(v), true
	}
	return false, false
}
