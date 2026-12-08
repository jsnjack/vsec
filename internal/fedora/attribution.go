package fedora

import (
	"log/slog"
	"regexp"
	"sort"
	"strings"
)

var cveRE = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

// componentRE reads the component after the leading CVE ids of a Red Hat bug
// title: "CVE-2026-1, CVE-2026-2 curl: …" names curl.
var componentRE = regexp.MustCompile(`^\s*(?:(?:TRIAGE|EMBARGOED)\s+)?(?:CVE-\d{4}-\d{4,}[\s,]*)+(?:\[[^\]]*\]\s*)?([A-Za-z0-9][\w.+-]*):`)

// build is one build of an update.
type build struct {
	NVR  string
	Name string
	EVR  EVR
}

// attribution ties a vulnerability id to the build that fixes it. Build is empty
// when the id belongs to the whole update because it cannot be tied to one build.
type attribution struct {
	Build string
	CVE   string
}

// attribute parses the builds of u, attributes its CVE ids to them, and decides
// whether the update is kept: every security update, and any other update that
// names a CVE or has a security bug.
func attribute(u bodhiUpdate) ([]build, []attribution, bool) {
	var builds []build
	for _, b := range u.Builds {
		if b.Type != "" && b.Type != "rpm" {
			continue
		}
		name, evr, err := ParseNVR(b.NVR)
		if err != nil {
			slog.Debug("skip Bodhi build", "update", u.Alias, "error", err)
			continue
		}
		if b.Epoch != nil {
			evr.Epoch = *b.Epoch
		}
		builds = append(builds, build{NVR: b.NVR, Name: name, EVR: evr})
	}
	seen := map[attribution]bool{}
	var out []attribution
	add := func(nvr, cve string) {
		a := attribution{Build: nvr, CVE: strings.ToUpper(cve)}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	single := len(builds) == 1
	securityBug := false
	// 1. CVE ids in a bug title belong to the component named after them.
	for _, bug := range u.Bugs {
		if !bug.Security {
			continue
		}
		securityBug = true
		cves := cveRE.FindAllString(bug.Title, -1)
		if len(cves) == 0 {
			continue
		}
		target := ""
		switch {
		case single:
			target = builds[0].NVR
		default:
			if m := componentRE.FindStringSubmatch(bug.Title); m != nil {
				target = buildNamed(builds, m[1])
			}
		}
		for _, c := range cves {
			add(target, c)
		}
	}
	// 2 and 3. CVE ids in the title and notes belong to the only build, or to the one
	// build their line names, or else to the whole update.
	for _, line := range strings.Split(u.Title+"\n"+u.Notes, "\n") {
		cves := cveRE.FindAllString(line, -1)
		if len(cves) == 0 {
			continue
		}
		target := ""
		switch {
		case single:
			target = builds[0].NVR
		case len(builds) > 1:
			target = buildMentioned(builds, line)
		}
		for _, c := range cves {
			add(target, c)
		}
	}
	out = dropCoveredUpdateWide(out)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Build != out[j].Build {
			return out[i].Build < out[j].Build
		}
		return out[i].CVE < out[j].CVE
	})
	keep := u.Type == "security" || len(out) > 0 || securityBug
	return builds, out, keep
}

// dropCoveredUpdateWide removes whole-update attributions of ids that are also
// tied to a build: the build is the more precise answer.
func dropCoveredUpdateWide(in []attribution) []attribution {
	tied := map[string]bool{}
	for _, a := range in {
		if a.Build != "" {
			tied[a.CVE] = true
		}
	}
	out := in[:0]
	for _, a := range in {
		if a.Build == "" && tied[a.CVE] {
			continue
		}
		out = append(out, a)
	}
	return out
}

// buildNamed returns the NVR of the build whose source package is name, or "".
func buildNamed(builds []build, name string) string {
	for _, b := range builds {
		if b.Name == name {
			return b.NVR
		}
	}
	return ""
}

// buildMentioned returns the NVR of the only build whose name appears in line as a
// whole word, or "" when none or several do.
func buildMentioned(builds []build, line string) string {
	found := ""
	for _, b := range builds {
		if !mentions(line, b.Name) {
			continue
		}
		if found != "" && found != b.NVR {
			return ""
		}
		found = b.NVR
	}
	return found
}

// mentions reports whether name appears in line as a package name, not as part of
// a longer one: curl matches "curl:" and "curl-8.18.0" but not "libcurl",
// "curl-minimal" or, for python3, "python3.14".
func mentions(line, name string) bool {
	for start := 0; start < len(line); {
		i := strings.Index(line[start:], name)
		if i < 0 {
			return false
		}
		i += start
		end := i + len(name)
		start = i + 1
		if i > 0 && isNameByte(line[i-1]) {
			continue
		}
		if end < len(line) {
			next := line[end]
			switch {
			case isAlnum(next) || next == '_' || next == '+':
				continue
			case next == '-' && (end+1 >= len(line) || !isDigit(line[end+1])):
				continue
			case next == '.' && end+1 < len(line) && isDigit(line[end+1]):
				continue
			}
		}
		return true
	}
	return false
}

func isNameByte(c byte) bool {
	return isAlnum(c) || c == '_' || c == '.' || c == '+' || c == '-'
}
