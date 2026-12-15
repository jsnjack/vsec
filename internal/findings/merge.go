package findings

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/jsnjack/vsec/internal/inventory"
)

// Input is everything the matchers reported for one inventory.
type Input struct {
	Inventory string
	Location  string
	Packages  []inventory.Package
	Grype     []Finding
	Fedora    []Finding
	// FedoraFixed are the ids Fedora's data names for installed RPMs that the
	// installed builds already fix, in the image's release or, for the same
	// build, in another (fedora.Matcher.FixedElsewhere).
	FedoraFixed []Finding
	Govuln      []Finding
	// FedoraUnfixed are the vulnerabilities of installed RPMs that no
	// Fedora update for the image's release fixes yet
	// (fedora.Matcher.Unfixed). They are vsec's conclusion, not Fedora's
	// data, so they decide nothing for the language packages RPMs own.
	FedoraUnfixed []Finding
	// ThirdParty are Grype's matches of software found inside RPMs the
	// distribution did not build (ThirdPartyRPM): no distribution's data
	// names those RPMs, so no rule for RPMs sets them aside.
	ThirdParty []Finding
	// ThirdPartyRPMs names the RPMs the distribution did not build. Without
	// Fedora data a language package an RPM owns is dropped, as the RPM's
	// findings stand for it; such an RPM has none, so its packages stay.
	ThirdPartyRPMs map[string]bool
	FedoraData     bool     // the Fedora matcher had data for the image's release
	NotShipped     []string // globs of files whose packages are not shipped
	// TestOnly are packages a file lists only for development and tests: Go
	// modules a go.mod does not require and npm development dependencies. They
	// are not shipped from that file.
	TestOnly []inventory.ModuleRef
}

// CrossCheck compares Grype's RPM findings with the Fedora matcher's.
type CrossCheck struct {
	Both       int // reported by both
	GrypeOnly  int // only Grype: Fedora data may lack the CVE, or Grype's data is wrong
	FedoraOnly int // only the Fedora matcher: usually CVEs named only in update notes
}

// Result is the merged findings of one inventory.
type Result struct {
	Findings   []Finding
	CrossCheck CrossCheck
	OwnedByRPM int // findings dropped because Fedora's data decides them for the RPM that owns the package's files
	// SetAside are the matches Merge kept out of the findings, with the rule
	// that did, for vsec explain.
	SetAside []SetAside
}

// Merge filters, deduplicates and labels the findings of one inventory.
func Merge(in Input) Result {
	var res Result
	owned := ownedByRPM(in.Packages)
	named := fedoraNamed(in.Fedora, in.FedoraFixed)
	var all []Finding
	var grypeRPM []Finding
	for _, f := range in.Grype {
		if rpm := owned.any(f); rpm != "" && ((!in.FedoraData && !in.ThirdPartyRPMs[rpm]) || named(rpm, f)) {
			res.OwnedByRPM++
			res.SetAside = append(res.SetAside, SetAside{Finding: f, Reason: asideOwnedByRPM(rpm, in.FedoraData)})
			continue
		}
		if f.Ecosystem == inventory.RPM && in.FedoraData {
			grypeRPM = append(grypeRPM, f)
			res.SetAside = append(res.SetAside, SetAside{Finding: f, Reason: AsideGrypeFedora})
			continue
		}
		all = append(all, f)
	}
	fedora := append([]Finding(nil), in.Fedora...)
	res.CrossCheck = crossCheck(grypeRPM, fedora)
	all = append(all, fedora...)
	all = append(all, in.FedoraUnfixed...)
	all = append(all, in.Govuln...)
	all = append(all, in.ThirdParty...)
	testOnly := map[string]bool{}
	for _, m := range in.TestOnly {
		testOnly[m.File+"\x00"+pkgKey(m.Ecosystem, m.Module, m.Version)] = true
	}
	for i := range all {
		all[i].Inventory = in.Inventory
		if all[i].Location == "" {
			all[i].Location = in.Location
		}
		all[i].Shipped = shipped(all[i], in.NotShipped, testOnly)
	}
	res.Findings = dedupe(all)
	for i := range res.Findings {
		if f := &res.Findings[i]; !f.ThirdPartyRPM {
			f.RPM = owned.all(*f)
			f.ThirdPartyRPM = f.RPM != "" && in.ThirdPartyRPMs[f.RPM]
		}
	}
	return res
}

// rpmFiles names the RPM that owns each language package: a package of the
// same name and version at the same path. The same name and version
// elsewhere is another copy, such as pip in a virtual environment next to
// Fedora's python3-pip. A finding without paths, from an SBOM without
// locations, goes by name and version alone.
type rpmFiles struct {
	byPath, byName map[string]string
}

func ownedByRPM(pkgs []inventory.Package) rpmFiles {
	o := rpmFiles{byPath: map[string]string{}, byName: map[string]string{}}
	for _, p := range pkgs {
		if p.RPM == "" {
			continue
		}
		key := pkgKey(p.Ecosystem, p.Name, p.Version)
		o.byName[key] = p.RPM
		for _, path := range p.Paths {
			o.byPath[key+"\x00"+path] = p.RPM
		}
	}
	return o
}

// any returns the RPM that owns f's package at one of its paths, or "".
func (o rpmFiles) any(f Finding) string {
	key := pkgKey(f.Ecosystem, f.Package, f.Version)
	if len(f.Paths) == 0 {
		return o.byName[key]
	}
	for _, path := range f.Paths {
		if rpm := o.byPath[key+"\x00"+path]; rpm != "" {
			return rpm
		}
	}
	return ""
}

// all returns the RPM that owns f's package at every one of its paths, or ""
// when a copy is outside it.
func (o rpmFiles) all(f Finding) string {
	key := pkgKey(f.Ecosystem, f.Package, f.Version)
	if len(f.Paths) == 0 {
		return o.byName[key]
	}
	rpm := ""
	for i, path := range f.Paths {
		r := o.byPath[key+"\x00"+path]
		if r == "" || (i > 0 && r != rpm) {
			return ""
		}
		rpm = r
	}
	return rpm
}

// fedoraNamed reports whether Fedora's data names one of f's ids for an RPM,
// as open or as fixed in the installed build. Fedora's data then decides it:
// Fedora often fixes a CVE with a patch and keeps the version number, as
// python3-pip 26.0.1-3.fc44 fixed CVE-2026-13346, so the language package's
// version says nothing. When Fedora names none of its ids, the language
// advisory is the only evidence: Fedora 44's nodejs22 22.23.4-5 update names
// no CVE, while the same build for Fedora 45 names the tar and
// brace-expansion CVEs of the npm it bundles.
func fedoraNamed(lists ...[]Finding) func(rpm string, f Finding) bool {
	named := map[string]bool{}
	for _, list := range lists {
		for _, f := range list {
			for _, id := range ids(f) {
				named[f.Package+"\x00"+id] = true
			}
		}
	}
	return func(rpm string, f Finding) bool {
		for _, id := range ids(f) {
			if named[rpm+"\x00"+id] {
				return true
			}
		}
		return false
	}
}

func pkgKey(eco, name, version string) string {
	return eco + "\x00" + name + "\x00" + normalizeVersion(eco, version)
}

// normalizeVersion makes Grype's and govulncheck's spellings of a Go version equal.
func normalizeVersion(eco, v string) string {
	switch eco {
	case inventory.Go:
		return strings.TrimPrefix(v, "v")
	case inventory.GoStdlib:
		return strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
	}
	return v
}

// shipped reports whether f was found in any file that ships it: a file outside
// the not-shipped globs, which does not list f's package only for development
// and tests. A finding without paths is shipped.
func shipped(f Finding, notShipped []string, testOnly map[string]bool) bool {
	if len(f.Paths) == 0 {
		return true
	}
	for _, p := range f.Paths {
		if testOnly[p+"\x00"+pkgKey(f.Ecosystem, f.Package, f.Version)] {
			continue
		}
		rel := strings.TrimPrefix(p, "/")
		excluded := false
		for _, g := range notShipped {
			if ok, err := doublestar.Match(g, rel); err == nil && ok {
				excluded = true
				break
			}
		}
		if !excluded {
			return true
		}
	}
	return false
}

func ids(f Finding) []string { return append([]string{f.ID}, f.Aliases...) }

// Identifiers returns every id of f and what ties it to other ids of the
// same vulnerability without being an id itself (see links): findings of
// one package that share any of them are the same vulnerability.
func Identifiers(f Finding) []string { return append(ids(f), links(f)...) }

// links names what ties f to another id of the same vulnerability without
// being an id itself: the golang/vulndb issue a Go report is numbered after.
// GitHub copies new Go reports into advisories that link to that issue, and
// for days neither lists the other as an alias, so GHSA-8r27-mm5g-38ww and
// GO-2026-6905 showed as two vulnerabilities.
func links(f Finding) []string {
	var out []string
	if f.GoReport > 0 {
		out = append(out, goReportKey(f.GoReport))
	}
	for _, id := range ids(f) {
		if n := goReportNumber(id); n > 0 {
			out = append(out, goReportKey(n))
		}
	}
	return out
}

func goReportKey(n int) string { return "golang/vulndb#" + strconv.Itoa(n) }

// goReportNumber returns the golang/vulndb issue a Go id is numbered after:
// 6905 for GO-2026-6905; 0 for any other id.
func goReportNumber(id string) int {
	rest, ok := strings.CutPrefix(id, "GO-")
	if !ok {
		return 0
	}
	_, num, ok := strings.Cut(rest, "-")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(num)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

var goReportURL = regexp.MustCompile(`^https?://github\.com/golang/vulndb/issues/(\d+)/?$`)

// GoReportOf returns the golang/vulndb issue that one of an advisory's
// reference URLs names, or 0.
func GoReportOf(urls []string) int {
	for _, u := range urls {
		if m := goReportURL.FindStringSubmatch(u); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				return n
			}
		}
	}
	return 0
}

// crossCheck compares Grype's RPM findings with the Fedora matcher's, and
// enriches each Fedora finding Grype confirms: it names Grype as a matcher, and
// takes Grype's severity when Bodhi gave none and Grype's KEV, EPSS and
// vulnerability details, which Bodhi lacks. fedora is changed in place.
func crossCheck(grype, fedora []Finding) CrossCheck {
	var cc CrossCheck
	byID := map[string][]int{}
	for i, g := range grype {
		for _, id := range ids(g) {
			k := pkgKey(g.Ecosystem, g.Package, g.Version) + "\x00" + id
			byID[k] = append(byID[k], i)
		}
	}
	confirmed := map[int]bool{}
	for i := range fedora {
		f := &fedora[i]
		hits := map[int]bool{}
		for _, id := range ids(*f) {
			for _, gi := range byID[pkgKey(f.Ecosystem, f.Package, f.Version)+"\x00"+id] {
				hits[gi] = true
			}
		}
		if len(hits) == 0 {
			cc.FedoraOnly++
			continue
		}
		f.Matchers = append(append([]string{}, f.Matchers...), MatcherGrype)
		for gi := range hits {
			confirmed[gi] = true
			g := grype[gi]
			if f.Severity == Unknown {
				f.Severity, f.SeverityFrom = g.Severity, g.SeverityFrom
			}
			f.KEV = f.KEV || g.KEV
			f.EPSS = max(f.EPSS, g.EPSS)
			f.Details.Fill(g.Details)
		}
	}
	cc.Both = len(confirmed)
	cc.GrypeOnly = len(grype) - cc.Both
	return cc
}

// dedupe merges findings of the same package version whose ids or aliases
// overlap: the alias graph, per package version.
func dedupe(all []Finding) []Finding {
	parent := make([]int, len(all))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	owner := map[string]int{}
	for i, f := range all {
		base := f.Inventory + "\x00" + f.Location + "\x00" + pkgKey(f.Ecosystem, f.Package, f.Version)
		for _, id := range Identifiers(f) {
			key := base + "\x00" + id
			if j, ok := owner[key]; ok {
				parent[find(i)] = find(j)
			} else {
				owner[key] = i
			}
		}
	}
	groups := map[int][]int{}
	var roots []int
	for i := range all {
		r := find(i)
		if _, ok := groups[r]; !ok {
			roots = append(roots, r)
		}
		groups[r] = append(groups[r], i)
	}
	out := make([]Finding, 0, len(roots))
	for _, r := range roots {
		members := groups[r]
		merged := all[members[0]]
		for _, i := range members[1:] {
			merged = combine(merged, all[i])
		}
		out = append(out, finish(merged))
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

// matcherRank orders whose fix information wins: Fedora's own data first.
var matcherRank = map[string]int{MatcherFedora: 0, MatcherGovulncheck: 1, MatcherGrype: 2, MatcherVendored: 3}

func rank(f Finding) int {
	best := 9
	for _, m := range f.Matchers {
		if r, ok := matcherRank[m]; ok && r < best {
			best = r
		}
	}
	return best
}

func combine(a, b Finding) Finding {
	primary, other := a, b
	if rank(b) < rank(a) {
		primary, other = b, a
	}
	out := primary
	out.Matchers = union(a.Matchers, b.Matchers)
	out.Aliases = union(ids(a), ids(b))
	out.GoReport = max(a.GoReport, b.GoReport)
	out.Paths = union(a.Paths, b.Paths)
	// The highest severity, with whoever rated it.
	out.Severity, out.SeverityFrom = a.Severity, a.SeverityFrom
	if b.Severity > a.Severity || (b.Severity == a.Severity && a.SeverityFrom == "") {
		out.Severity, out.SeverityFrom = b.Severity, b.SeverityFrom
	}
	out.KEV = a.KEV || b.KEV
	out.EPSS = max(a.EPSS, b.EPSS)
	out.Details.Fill(other.Details)
	out.Shipped = a.Shipped || b.Shipped
	if out.FixState == FixUnknown {
		out.FixState, out.FixedIn, out.FixDate = other.FixState, other.FixedIn, other.FixDate
	}
	if out.FixDate.IsZero() && out.FixedIn == other.FixedIn {
		out.FixDate = other.FixDate
	}
	if out.Advisory == "" {
		out.Advisory = other.Advisory
	}
	if out.SourcePackage == "" {
		out.SourcePackage = other.SourcePackage
	}
	// govulncheck decides reachability; the strongest statement wins.
	out.Reachability = strongest(a.Reachability, b.Reachability)
	if a.Data == DataAdvisory || b.Data == DataAdvisory {
		out.Data = DataAdvisory
	}
	if a.Data == DataFedora || b.Data == DataFedora {
		out.Data = DataFedora
	}
	return out
}

var reachRank = map[string]int{ReachUnknown: 0, ReachNotPresent: 1, ReachPresent: 2, ReachCalled: 3}

// Strongest returns the stronger of two reachability states: called over
// present over not present over unknown.
func Strongest(a, b string) string { return strongest(a, b) }

func strongest(a, b string) string {
	if reachRank[b] > reachRank[a] {
		return b
	}
	return a
}

// finish picks the primary id, the lowest CVE when there is one, and sorts lists.
func finish(f Finding) Finding {
	all := union(ids(f), nil)
	primary := f.ID
	for _, id := range all {
		if strings.HasPrefix(id, "CVE-") {
			if !strings.HasPrefix(primary, "CVE-") || id < primary {
				primary = id
			}
		}
	}
	f.ID = primary
	f.Aliases = nil
	for _, id := range all {
		if id != primary {
			f.Aliases = append(f.Aliases, id)
		}
	}
	sort.Strings(f.Matchers)
	sort.Strings(f.Paths)
	return f
}

func union(a, b []string) []string {
	set := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if s != "" && !set[s] {
			set[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func less(a, b Finding) bool {
	if a.Severity != b.Severity {
		return a.Severity > b.Severity
	}
	if a.Package != b.Package {
		return a.Package < b.Package
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	return a.Location < b.Location
}
