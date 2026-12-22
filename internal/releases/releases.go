// Package releases knows which stable versions of a package were published,
// for the packages whose advisories name a pre-release as the fix.
//
// GitHub writes "fixed in 3.0.0-alpha.0" when that is the first version with
// the fix. A product should move to a stable release, and the advisory does
// not say which there is: dropping the suffix names a version that was never
// published for three in ten of these advisories. So vsec update asks npm,
// PyPI and the Go module proxy, and matching reads the stored answers.
package releases

import (
	"regexp"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/inventory"

	"github.com/Masterminds/semver/v3"
	pep440 "github.com/aquasecurity/go-pep440-version"
)

// Ecosystems are those whose package index vsec asks.
var Ecosystems = []string{inventory.NPM, inventory.Python, inventory.Go}

// goCommit matches a Go pseudo-version, which names a commit: semver reads it
// as a pre-release, but a product on one follows no pre-release series.
var goCommit = regexp.MustCompile(`[-.]\d{14}-[0-9a-f]{12}$`)

// IsPreRelease reports whether version is a pre-release of its ecosystem:
// 3.0.0-alpha.0, 2.0.0b17, 1.0.dev3. A version that cannot be read is not.
func IsPreRelease(ecosystem, version string) bool {
	if ecosystem == inventory.Python {
		v, err := pep440.Parse(version)
		return err == nil && v.IsPreRelease()
	}
	if ecosystem == inventory.Go && goCommit.MatchString(strings.TrimSuffix(version, "+incompatible")) {
		return false
	}
	v, err := semver.NewVersion(version)
	return err == nil && v.Prerelease() != ""
}

// Compare orders two versions of an ecosystem; ok is false when one cannot be
// read.
func Compare(ecosystem, a, b string) (order int, ok bool) {
	if ecosystem == inventory.Python {
		x, errX := pep440.Parse(a)
		y, errY := pep440.Parse(b)
		if errX != nil || errY != nil {
			return 0, false
		}
		return x.Compare(y), true
	}
	x, errX := semver.NewVersion(a)
	y, errY := semver.NewVersion(b)
	if errX != nil || errY != nil {
		return 0, false
	}
	return x.Compare(y), true
}

// From returns the versions at or above lowest, lowest first.
func From(ecosystem string, versions []string, lowest string) []string {
	var out []string
	for _, v := range versions {
		if order, ok := Compare(ecosystem, v, lowest); ok && order >= 0 {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		order, _ := Compare(ecosystem, a, b)
		return order
	})
	return out
}

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

// normalName is the name a package is stored under: PyPI reads Foo_Bar and
// foo-bar as one project.
func normalName(ecosystem, name string) string {
	if ecosystem == inventory.Python {
		return strings.ToLower(pythonSeparators.ReplaceAllString(name, "-"))
	}
	return name
}
