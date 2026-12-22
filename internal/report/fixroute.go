package report

import (
	"strconv"
	"strings"

	"github.com/jsnjack/vsec/internal/findings"
)

// Fix routes: what fixing a finding takes, cheapest first.
const (
	routeRebuild = "rebuild" // a distribution package: rebuild the image with updates
	routePatch   = "patch"   // a patch release of the same minor version
	routeMinor   = "minor"   // a newer minor version
	routeMajor   = "major"   // a newer major version, which may break callers
	routeUpgrade = "upgrade" // versions vsec cannot compare
)

var routeRank = map[string]int{routeRebuild: 0, routePatch: 1, routeMinor: 2, routeMajor: 3, routeUpgrade: 4}

// distroEcosystems install their packages from the distribution's updates.
var distroEcosystems = map[string]bool{"rpm": true, "deb": true, "apk": true}

// fixRoute says what fixing f takes: "" when it has no released fix, rebuild
// for a distribution package, otherwise the smallest version step to a fixed
// version. A package an RPM installs has none: its upstream fix reaches the
// image only with an update of the RPM, which Fedora's data does not name.
// Software inside a third-party RPM has the step to the fixed release the
// RPM is rebuilt from.
func fixRoute(f findings.Finding) string {
	if !f.Open() || f.FixState != findings.FixAvailable || (f.RPM != "" && !f.ThirdPartyRPM) {
		return ""
	}
	fixed := releasedFix(f)
	if fixed == "" {
		return ""
	}
	if distroEcosystems[f.Ecosystem] {
		return routeRebuild
	}
	best := ""
	for _, v := range strings.Split(fixed, ", ") {
		step := versionStep(f.Version, v)
		if best == "" || routeRank[step] < routeRank[best] {
			best = step
		}
	}
	return best
}

// fixTarget returns the fixed version of f that route leads to: the lowest
// one of that step, so a patch route names the patch release.
func fixTarget(f findings.Finding, route string) string {
	fixed := releasedFix(f)
	if route == routeRebuild {
		return fixed
	}
	lowest := ""
	for _, v := range strings.Split(fixed, ", ") {
		if versionStep(f.Version, v) == route && (lowest == "" || compareVersions(v, lowest) < 0) {
			lowest = v
		}
	}
	if lowest == "" {
		return fixed
	}
	return lowest
}

// versionStep compares an installed and a fixed version by their leading
// numbers: 1.4.2 → 1.4.5 is a patch, → 1.6.0 minor, → 2.0.1 major. A fixed
// version below the installed one, as a fix on an older branch, does not
// count as the way forward.
func versionStep(installed, fixed string) string {
	a, b := numbers(installed), numbers(fixed)
	if len(a) == 0 || len(b) == 0 {
		return routeUpgrade
	}
	for len(a) < 3 {
		a = append(a, 0)
	}
	for len(b) < 3 {
		b = append(b, 0)
	}
	switch {
	case b[0] != a[0]:
		if b[0] < a[0] {
			return routeUpgrade
		}
		return routeMajor
	case b[1] != a[1]:
		if b[1] < a[1] {
			return routeUpgrade
		}
		return routeMinor
	default:
		return routePatch
	}
}

// numbers reads the dot-separated numbers a version starts with: v1.4.2-rc1 →
// 1, 4, 2; go1.25.3 → 1, 25, 3.
func numbers(v string) []int {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
	if i := strings.Index(v, ":"); i >= 0 { // an epoch
		v = v[i+1:]
	}
	var out []int
	for _, part := range strings.Split(v, ".") {
		end := 0
		for end < len(part) && part[end] >= '0' && part[end] <= '9' {
			end++
		}
		if end == 0 {
			break
		}
		n, err := strconv.Atoi(part[:end])
		if err != nil {
			break
		}
		out = append(out, n)
		if end < len(part) {
			break
		}
	}
	return out
}
