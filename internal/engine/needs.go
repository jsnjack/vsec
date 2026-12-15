package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/ranges"

	"github.com/anchore/syft/syft/artifact"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// needsOf names the packages that need each Python and npm package, with the
// version range they declare for it. Syft's relationships pair the packages;
// for installed Python packages they include every optional extra that happens
// to be installed, a third of those of 101 images, so the requirement behind
// each pair decides. Go needs none: go get raises whatever the new version
// requires.
func needsOf(s *sbom.SBOM) map[artifact.ID][]inventory.Need {
	extras := activeExtras(s)
	out := map[artifact.ID][]inventory.Need{}
	for _, rel := range s.Relationships {
		if rel.Type != artifact.DependencyOfRelationship {
			continue
		}
		pkg, ok := rel.From.(syftpkg.Package)
		if !ok {
			continue
		}
		by, ok := rel.To.(syftpkg.Package)
		if !ok || by.Type != pkg.Type || by.Name == pkg.Name {
			continue
		}
		if n, ok := needOf(by, pkg, extras); ok && !slices.Contains(out[pkg.ID()], n) {
			out[pkg.ID()] = append(out[pkg.ID()], n)
		}
	}
	for _, needs := range out {
		slices.SortFunc(needs, func(a, b inventory.Need) int {
			return strings.Compare(a.Name+"\x00"+a.Version+"\x00"+a.Requires, b.Name+"\x00"+b.Version+"\x00"+b.Requires)
		})
	}
	return out
}

// needOf gives by's requirement for pkg; ok is false when it has none that
// applies to this copy.
func needOf(by, pkg syftpkg.Package, extras map[string]map[string]bool) (inventory.Need, bool) {
	n := inventory.Need{Name: by.Name, Version: by.Version}
	var reqs []requirement
	switch m := by.Metadata.(type) {
	case syftpkg.PythonPackage:
		reqs = requirements(m.RequiresDist)
	case syftpkg.PythonPdmLockEntry:
		reqs = requirements(m.Dependencies)
	case syftpkg.PythonPoetryLockEntry:
		for _, d := range m.Dependencies {
			reqs = append(reqs, requirement{name: pythonName(d.Name), spec: anyIfEmpty(d.Version), marker: d.Markers})
		}
	case syftpkg.PythonUvLockEntry:
		// uv.lock names dependencies without their ranges.
		for _, d := range m.Dependencies {
			reqs = append(reqs, requirement{name: pythonName(d.Name), marker: d.Markers})
		}
	case syftpkg.NpmPackageLockEntry:
		return npmNeed(n, m.Dependencies[pkg.Name], pkg)
	case syftpkg.YarnLockEntry:
		return npmNeed(n, m.Dependencies[pkg.Name], pkg)
	case syftpkg.BunLockEntry:
		return npmNeed(n, m.Dependencies[pkg.Name], pkg)
	case syftpkg.PnpmLockEntry:
		// pnpm-lock.yaml records the version it resolved, not the range.
		version, _, _ := strings.Cut(m.Dependencies[pkg.Name], "(")
		return n, version == pkg.Version
	default:
		return n, false
	}
	// Several requirements for one package all hold, so their ranges add up.
	// One limited to some environments counts only when no other does.
	var always, limited []requirement
	for _, r := range reqs {
		switch {
		case r.name != pythonName(pkg.Name) || !r.applies(extras[pythonName(by.Name)]):
		case environmentVar.MatchString(r.marker):
			limited = append(limited, r)
		default:
			always = append(always, r)
		}
	}
	if len(always) == 0 {
		if len(limited) == 0 {
			return n, false
		}
		n.Requires, n.Marker = limited[0].spec, limited[0].marker
		return n, true
	}
	var specs []string
	for _, r := range always {
		if r.spec != ranges.Any && r.spec != "" && !slices.Contains(specs, r.spec) {
			specs = append(specs, r.spec)
		}
	}
	if n.Requires = strings.Join(specs, ","); n.Requires == "" {
		n.Requires = always[0].spec
	}
	return n, true
}

// npmNeed is a requirement of an npm lockfile. A lockfile can hold several
// versions of a package, and Syft pairs a dependent with all of them: one
// its range does not allow is another package's copy.
func npmNeed(n inventory.Need, requires string, pkg syftpkg.Package) (inventory.Need, bool) {
	if requires == "" {
		return n, false
	}
	n.Requires = requires
	allows, known := ranges.Allows(inventory.NPM, requires, pkg.Version)
	return n, allows || !known
}

// requirement is one dependency specifier of a Python package (PEP 508).
type requirement struct {
	name   string
	extras []string
	spec   string // the version range, "*" for any, "" when not recorded
	marker string
}

var (
	requirementName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*(.*)$`)
	nameRuns        = regexp.MustCompile(`[-_.]+`)
	extraMarker     = regexp.MustCompile(`\bextra\s*==\s*["']([^"']+)["']|["']([^"']+)["']\s*==\s*extra\b`)
	environmentVar  = regexp.MustCompile(`\b(python_version|python_full_version|os_name|sys_platform|platform_\w+|implementation_\w+)\b`)
)

func requirements(specs []string) []requirement {
	var out []requirement
	for _, s := range specs {
		text, marker, _ := strings.Cut(s, ";")
		m := requirementName.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		r := requirement{name: pythonName(m[1]), marker: strings.TrimSpace(marker)}
		for e := range strings.SplitSeq(m[2], ",") {
			if e = strings.TrimSpace(e); e != "" {
				r.extras = append(r.extras, pythonName(e))
			}
		}
		r.spec = anyIfEmpty(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(m[3]), "("), ")"))
		out = append(out, r)
	}
	return out
}

// applies reports whether r holds with the extras of its package that are
// asked for: a requirement of an extra nobody asks for does not.
func (r requirement) applies(extras map[string]bool) bool {
	ms := extraMarker.FindAllStringSubmatch(r.marker, -1)
	if len(ms) == 0 {
		return true
	}
	return slices.ContainsFunc(ms, func(m []string) bool { return extras[pythonName(m[1]+m[2])] })
}

// activeExtras are the extras other installed packages ask for, by package:
// fastapi[standard] asks for uvicorn[standard]. What the product itself asks
// for is not recorded, so a package only such an extra needs has no dependent.
func activeExtras(s *sbom.SBOM) map[string]map[string]bool {
	reqs := map[string][]requirement{}
	for p := range s.Artifacts.Packages.Enumerate(syftpkg.PythonPkg) {
		if m, ok := p.Metadata.(syftpkg.PythonPackage); ok {
			reqs[pythonName(p.Name)] = append(reqs[pythonName(p.Name)], requirements(m.RequiresDist)...)
		}
	}
	active := map[string]map[string]bool{}
	for changed := true; changed; {
		changed = false
		for name, rs := range reqs {
			for _, r := range rs {
				if len(r.extras) == 0 || !r.applies(active[name]) {
					continue
				}
				if active[r.name] == nil {
					active[r.name] = map[string]bool{}
				}
				for _, e := range r.extras {
					if !active[r.name][e] {
						active[r.name][e], changed = true, true
					}
				}
			}
		}
	}
	return active
}

// pythonName writes a package or extra name as PEP 503 compares them.
func pythonName(s string) string {
	return strings.ToLower(nameRuns.ReplaceAllString(strings.TrimSpace(s), "-"))
}

func anyIfEmpty(spec string) string {
	if spec = strings.TrimSpace(spec); spec == "" {
		return ranges.Any
	}
	return spec
}
