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
// version.
func fixRoute(f findings.Finding) string {
	if !f.Open() || f.FixState != findings.FixAvailable {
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

// fixTarget returns the fixed version of f that route leads to: the nearest
// one of that step, so a patch route names the patch release.
func fixTarget(f findings.Finding, route string) string {
	fixed := releasedFix(f)
	if route == routeRebuild {
		return fixed
	}
	for _, v := range strings.Split(fixed, ", ") {
		if versionStep(f.Version, v) == route {
			return v
		}
	}
	return fixed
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

// cweNames name the weakness types found most often in dependencies, so the
// report says what kind of flaw a CWE id is without a lookup.
var cweNames = map[string]string{
	"CWE-20":   "Improper input validation",
	"CWE-22":   "Path traversal",
	"CWE-77":   "Command injection",
	"CWE-78":   "OS command injection",
	"CWE-79":   "Cross-site scripting",
	"CWE-89":   "SQL injection",
	"CWE-94":   "Code injection",
	"CWE-113":  "HTTP response splitting",
	"CWE-119":  "Memory buffer error",
	"CWE-120":  "Buffer overflow",
	"CWE-122":  "Heap buffer overflow",
	"CWE-125":  "Out-of-bounds read",
	"CWE-190":  "Integer overflow",
	"CWE-200":  "Information exposure",
	"CWE-203":  "Observable discrepancy",
	"CWE-208":  "Timing discrepancy",
	"CWE-269":  "Improper privilege management",
	"CWE-276":  "Incorrect default permissions",
	"CWE-287":  "Improper authentication",
	"CWE-295":  "Improper certificate validation",
	"CWE-306":  "Missing authentication",
	"CWE-327":  "Broken or risky cryptography",
	"CWE-345":  "Insufficient verification of data authenticity",
	"CWE-347":  "Improper signature verification",
	"CWE-352":  "Cross-site request forgery",
	"CWE-362":  "Race condition",
	"CWE-369":  "Divide by zero",
	"CWE-400":  "Uncontrolled resource consumption",
	"CWE-401":  "Memory leak",
	"CWE-415":  "Double free",
	"CWE-416":  "Use after free",
	"CWE-434":  "Unrestricted file upload",
	"CWE-444":  "HTTP request smuggling",
	"CWE-476":  "NULL pointer dereference",
	"CWE-502":  "Deserialization of untrusted data",
	"CWE-601":  "Open redirect",
	"CWE-611":  "XML external entities",
	"CWE-617":  "Reachable assertion",
	"CWE-674":  "Uncontrolled recursion",
	"CWE-680":  "Integer overflow to buffer overflow",
	"CWE-704":  "Incorrect type conversion",
	"CWE-770":  "Allocation without limits",
	"CWE-772":  "Missing release of resource",
	"CWE-787":  "Out-of-bounds write",
	"CWE-834":  "Excessive iteration",
	"CWE-835":  "Infinite loop",
	"CWE-862":  "Missing authorization",
	"CWE-863":  "Incorrect authorization",
	"CWE-908":  "Use of uninitialized resource",
	"CWE-918":  "Server-side request forgery",
	"CWE-1321": "Prototype pollution",
	"CWE-1333": "Inefficient regular expression",
}
