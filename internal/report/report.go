// Package report prints findings: grouped by severity on a terminal, as
// tab-separated rows for CI and pipes, and as a Markdown summary for CI pages.
package report

import (
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Header describes what the findings belong to.
type Header struct {
	Title   string   // product and release, directory, or image
	Details []string // commit, image count, snapshot, saved or not
	Unit    string   // what locations are, such as "locations"; "" leaves the count out
	Notes   []string // failures and warnings, listed in the CI summary
	Roots   []Root   // the places the scan read, for the Scanned section
	Files   []File   // the files it found packages in, for the Scanned section
	// Packages are every package the scan read, for the HTML report's
	// Packages section.
	Packages []Installed
	// ListFiles lists every file of the scanned directories and repositories
	// in the terminal and the CI summary, as a directory scan does, instead
	// of one line per ecosystem.
	ListFiles bool
	// Ecosystems are the ecosystems --ecosystem shows; nil shows all. The
	// HTML page holds every row and opens with these selected.
	Ecosystems []string
	// HiddenOpen counts the open vulnerabilities in other ecosystems, which
	// the table, the TSV and the summary leave out.
	HiddenOpen int
	// Failures and Warnings of the run, and when the data the findings were
	// matched against is from: the JSON fix plan says whether it is complete.
	Failures []string
	Warnings []string
	// UnreadBases are the base images that could not be read. Each is only a
	// warning, but the findings are not complete without them.
	UnreadBases []string
	DataAsOf    time.Time
}

// FilterEcosystems keeps the findings in ecosystems and counts the open
// vulnerabilities it leaves out. No ecosystems keeps every finding.
func FilterEcosystems(list []findings.Finding, ecosystems []string) ([]findings.Finding, int) {
	if len(ecosystems) == 0 {
		return list, 0
	}
	var kept, left []findings.Finding
	for _, f := range list {
		if slices.Contains(ecosystems, f.Ecosystem) {
			kept = append(kept, f)
		} else {
			left = append(left, f)
		}
	}
	return kept, Count(left).Open
}

// HiddenText says how many open findings --ecosystem left out, or "".
func HiddenText(h Header) string {
	if h.HiddenOpen == 0 {
		return ""
	}
	return display.Plural(h.HiddenOpen, "open vulnerabilities") + " in other ecosystems not shown"
}

// Root is one place a scan read: the running system, an image, a repository
// at a commit, a directory or a file.
type Root struct {
	Location string   `json:"location"`          // as findings name it: an image name, "source", the host name
	Kind     string   `json:"kind"`              // host, image, source or artifact
	Read     string   `json:"read"`              // what was read: /, an image reference and digest, a directory, a commit, a file
	Skipped  []string `json:"skipped,omitempty"` // paths it did not read, such as /home or what git ignores
	// SBOM says where the place's SBOM came from: SBOMArchive, SBOMNew or
	// SBOMUnsaved. Findings are never stored: every scan matches the SBOM
	// against the newest data.
	SBOM    string `json:"sbom,omitempty"`
	Saved   string `json:"saved,omitempty"`   // the date an archived SBOM was saved, 2006-01-02
	Key     string `json:"key,omitempty"`     // the inventory it is saved as: image:sha256:…, source:shop@<commit> or artifact:sha256:…
	Archive string `json:"archive,omitempty"` // the directory that holds the saved SBOM, with ~ for the home directory
}

// Where a place's SBOM came from.
const (
	SBOMArchive = "archive" // saved by an earlier scan and read from the archive
	SBOMNew     = "new"     // taken by this scan and saved
	SBOMUnsaved = "unsaved" // taken by this scan and not saved
	SBOMFile    = "file"    // the SBOM given as the target, not saved
)

// SBOMText says where r's SBOM came from, for a person.
func (r Root) SBOMText() string {
	switch r.SBOM {
	case SBOMArchive:
		if r.Saved != "" {
			return "SBOM from the archive, saved " + r.Saved
		}
		return "SBOM from the archive"
	case SBOMNew:
		return "SBOM taken now and saved"
	case SBOMUnsaved:
		return "SBOM taken now, not saved"
	case SBOMFile:
		return "SBOM read from the file, not saved"
	}
	return ""
}

// SBOMSummary says where the SBOMs of roots came from: the one SBOM's text,
// or how many came from each place, such as "24 SBOMs from the archive".
func SBOMSummary(roots []Root) string {
	n := map[string]int{}
	total := 0
	for _, r := range roots {
		if r.SBOM != "" {
			n[r.SBOM]++
			total++
		}
	}
	if total == 0 {
		return ""
	}
	if total == 1 {
		for _, r := range roots {
			if r.SBOM != "" {
				return r.SBOMText()
			}
		}
	}
	where := []struct{ kind, text string }{
		{SBOMArchive, "from the archive"}, {SBOMNew, "taken now and saved"}, {SBOMUnsaved, "taken now, not saved"}, {SBOMFile, "read from files, not saved"},
	}
	var parts []string
	for _, w := range where {
		switch n[w.kind] {
		case 0:
		case total:
			return display.Count(total) + " SBOMs " + w.text
		default:
			parts = append(parts, display.Count(n[w.kind])+" "+w.text)
		}
	}
	return "SBOMs: " + strings.Join(parts, ", ")
}

// ArchiveText names where the saved SBOMs of roots are: the one directory,
// or each kind's directory with a placeholder for the key, such as
// ~/.local/share/vsec/archive/images/sha256-<digest>/.
func ArchiveText(roots []Root) string {
	var dirs []string
	for _, r := range roots {
		if r.Archive != "" && !slices.Contains(dirs, r.Archive) {
			dirs = append(dirs, r.Archive)
		}
	}
	if len(dirs) <= 1 {
		if len(dirs) == 1 {
			return dirs[0] + "/"
		}
		return ""
	}
	var out []string
	for _, r := range roots {
		if r.Archive == "" {
			continue
		}
		key := "<commit>"
		if r.Kind != "source" {
			key = "sha256-<digest>"
		}
		p := path.Dir(r.Archive) + "/" + key + "/"
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return strings.Join(out, ", ")
}

// File is one file a scan found packages in, or a file or base image a
// directory scan found.
type File struct {
	Location  string `json:"location,omitempty"` // the Root it is in
	Dir       string `json:"dir,omitempty"`      // the directory that holds it, such as a node_modules directory; "" for none
	Path      string `json:"path"`               // in the image or host, relative to a scanned directory, or an image reference
	Ecosystem string `json:"ecosystem"`          // python, npm, go, …, image for a base image, container
	Packages  int    `json:"packages"`           // packages read from it; -1 when it is not read itself
	Files     int    `json:"files,omitempty"`    // the files a line stands for when it groups several, such as one RPM's; 0 for one
	Note      string `json:"note,omitempty"`     // what else to know, such as the manifests a lockfile pins
	Warn      bool   `json:"warn,omitempty"`     // its dependencies are not checked, or it could not be read
}

// Installed is a package a scan read in one place.
type Installed struct {
	Location  string   // the Root it is in
	Ecosystem string   // as findings name it: rpm, npm, go, go-stdlib, …
	Name      string   //
	Version   string   // with the epoch, as findings write it
	Files     []string // the files it was read from, as the Scanned section names them
	RPM       string   // the RPM that installed it, for a language package
	Dev       bool     // used only for tests, development or the build: not shipped
	NeededBy  []inventory.Need
}

// Counts summarises a list of findings by vulnerability: one row of the HTML
// report, a package version and a vulnerability wherever it was found (see
// vulnerabilities). Every report counts these, so each number matches the rows
// a reader can see.
type Counts struct {
	Open       int // shipped, possibly reached and not a rejected CVE
	BySeverity map[findings.Severity]int
	NotShipped int
	NotUsed    int // on a host but not used, such as a kernel that does not run
	NotPresent int // Go code not present
	Rejected   int // the CVE was rejected: no vulnerability
	Locations  int // locations with open vulnerabilities
	Found      int // the open vulnerabilities counted once in each location they are open in
	KEV        int
	Fixable    int // open vulnerabilities with a released fix the product can take
	Changes    int // the changes of the fix plan that fix them
	NoFixYet   int // open vulnerabilities without one: Open - Fixable
}

// Sort orders findings by severity, highest first, then package, id and location.
func Sort(list []findings.Finding) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Location < b.Location
	})
}

// Count counts the open vulnerabilities by severity and those that are not
// open, by why.
func Count(list []findings.Finding) Counts {
	c := Counts{BySeverity: map[findings.Severity]int{}}
	locations := map[string]bool{}
	vs := vulnerabilities(list)
	c.Changes = len(planOf(vs, list).changes)
	for _, r := range vs {
		switch r.state() {
		case stateNotShipped:
			c.NotShipped++
		case stateNotUsed:
			c.NotUsed++
		case stateNotAffected:
			if r.rejected {
				c.Rejected++
			} else {
				c.NotPresent++
			}
		default:
			c.Open++
			c.BySeverity[r.severity]++
			c.Found += len(r.inventories)
			for _, l := range r.inventories {
				locations[l] = true
			}
			if r.kev {
				c.KEV++
			}
			if r.fixable {
				c.Fixable++
			}
		}
	}
	c.Locations = len(locations)
	c.NoFixYet = c.Open - c.Fixable
	return c
}

// WhereText says in how many locations the open vulnerabilities were found,
// in h's unit: "in 24 images". It is "" without a unit or open
// vulnerabilities.
func WhereText(h Header, c Counts) string {
	if h.Unit == "" || c.Open == 0 {
		return ""
	}
	unit := h.Unit
	if c.Locations == 1 {
		unit = strings.TrimSuffix(unit, "s")
	}
	return "in " + display.Count(c.Locations) + " " + unit
}

// rejected reports whether f would be open but its CVE was rejected: it is
// no vulnerability, so there is nothing to fix.
func rejected(f findings.Finding) bool {
	return f.Open() && f.Details.Status == findings.StatusRejected
}

// isOpen reports whether f counts as open in a report: shipped, possibly
// reached and not a rejected CVE.
func isOpen(f findings.Finding) bool { return f.Open() && !rejected(f) }

// The states of a row, as the HTML report's tabs name them.
const (
	stateOpen        = "open"
	stateNotShipped  = "not-shipped"
	stateNotUsed     = "not-used"
	stateNotAffected = "not-affected"
)

// row is one vulnerability of one package version, for RPMs all the ids of
// one advisory, across every location it was found in: a row of the HTML
// report and what every count counts.
type row struct {
	severity  findings.Severity
	pkg       string
	version   string
	id        string
	others    int
	fix       string
	ecosystem string
	pkgs      []string // the other binary packages of its source package, when grouped by source
	advisory  string
	// noDistroFix says who names the vulnerability for an RPM its
	// distribution has not fixed yet (findings.Finding.NoDistroFix).
	noDistroFix string
	// inTesting, expected and outlook say when its fix comes, as
	// findings.Finding.FixInTesting, FixExpected and FixOutlook do.
	inTesting string
	expected  time.Time
	outlook   string
	url       string // the page that explains id
	nvd       bool
	locations []string
	inFiles   bool // found in files of a source scan
	inImages  bool // found in images
	open      bool // one of its findings is open
	kev       bool
	rejected  bool   // a finding would be open but its CVE was rejected
	shipped   bool   // one of its findings is shipped
	used      bool   // one of its findings is used: not on a host unused
	unused    string // why a finding of it is on a host but not used
	fixable   bool   // an open finding of it has a released fix
	members   []int  // indexes of its findings in the list rows was given
	// inventories are the locations of the findings that describe it:
	// "source", an image or the host, which the HTML report filters by.
	inventories []string
}

// state says whether r is open and, if not, why: stateOpen,
// stateNotShipped, stateNotUsed or stateNotAffected, which a rejected CVE
// is too.
func (r row) state() string {
	switch {
	case r.open:
		return stateOpen
	case r.rejected:
		return stateNotAffected
	case !r.shipped:
		return stateNotShipped
	case !r.used:
		return stateNotUsed
	}
	return stateNotAffected
}

// stateOf says whether one finding is open and, if not, why, as state does
// for a row.
func stateOf(f findings.Finding) string {
	switch {
	case isOpen(f):
		return stateOpen
	case rejected(f):
		return stateNotAffected
	case !f.Shipped:
		return stateNotShipped
	case f.Unused != "":
		return stateNotUsed
	}
	return stateNotAffected
}

// describes reports whether f is one of the findings that say where r was
// found: its open ones when r is open, otherwise all. A row open in one
// image is not open where govulncheck found its code unused, so that image
// does not count as a place it was found in.
func (r row) describes(f findings.Finding) bool { return !r.open || isOpen(f) }

// describe sets where r was found, from the findings that describe it, and
// its status and advisory from the first finding in r's state: an open row
// whose first finding is not affected still names the fix of an open one.
func describe(r *row, list []findings.Finding, locate func(findings.Finding) []string) {
	locs, invs := map[string]bool{}, map[string]bool{}
	first := -1
	for _, i := range r.members {
		f := list[i]
		if first < 0 && stateOf(f) == r.state() {
			first = i
		}
		if !r.describes(f) {
			continue
		}
		for _, l := range locate(f) {
			locs[l] = true
		}
		invs[f.Location] = true
		if f.Location == "source" {
			r.inFiles = true
		} else {
			r.inImages = true
		}
	}
	r.locations, r.inventories = keys(locs), keys(invs)
	if first < 0 {
		first = r.members[0]
	}
	f := list[first]
	r.fix, r.noDistroFix, r.advisory = fixText(f), f.NoDistroFix, f.Advisory
	r.inTesting, r.expected, r.outlook = f.FixInTesting, f.FixExpected, f.FixOutlook
}

// vulnerabilities groups list as the HTML report's rows and every count do:
// one package version and one vulnerability wherever it was found, for RPMs
// all the ids of one advisory, and the binary packages of one distribution
// source package together.
func vulnerabilities(list []findings.Finding) []row {
	locate := locator(list)
	index := map[string]int{}
	ids := map[int]map[string]bool{}
	var out []row
	for fi, f := range list {
		group := f.ID
		if f.Advisory != "" && f.Ecosystem == "rpm" {
			group = f.Advisory
		}
		name := f.Package
		if distroEcosystems[f.Ecosystem] && f.SourcePackage != "" {
			name = f.SourcePackage
		}
		key := f.Ecosystem + "\x00" + name + "\x00" + f.Version + "\x00" + group
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			ids[i] = map[string]bool{}
			out = append(out, row{severity: f.Severity, pkg: f.Package, version: f.Version, id: f.ID, ecosystem: f.Ecosystem, url: pageURL(f.ID, f.Details)})
		}
		r := &out[i]
		r.members = append(r.members, fi)
		if f.Package != r.pkg && !slices.Contains(r.pkgs, f.Package) {
			r.pkgs = append(r.pkgs, f.Package)
		}
		ids[i][f.ID] = true
		r.severity = max(r.severity, f.Severity)
		r.open = r.open || isOpen(f)
		r.rejected = r.rejected || rejected(f)
		r.shipped = r.shipped || f.Shipped
		if f.Unused == "" {
			r.used = true
		} else if r.unused == "" {
			r.unused = f.Unused
		}
		r.fixable = r.fixable || (isOpen(f) && f.FixState == findings.FixAvailable && releasedFix(f) != "" && (f.RPM == "" || f.ThirdPartyRPM))
		r.kev = r.kev || f.KEV
		r.nvd = r.nvd || f.Data == findings.DataNVD
	}
	for i := range out {
		r := &out[i]
		all := keys(ids[i])
		r.id = all[0]
		for _, id := range all {
			if strings.HasPrefix(id, "CVE-") {
				r.id = id
				break
			}
		}
		r.others = len(all) - 1
		describe(r, list, locate)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].severity != out[j].severity {
			return out[i].severity > out[j].severity
		}
		if out[i].open != out[j].open {
			return out[i].open
		}
		if fi, fj := strings.HasPrefix(out[i].fix, "fixed in"), strings.HasPrefix(out[j].fix, "fixed in"); fi != fj {
			return fi
		}
		if out[i].pkg != out[j].pkg {
			return out[i].pkg < out[j].pkg
		}
		return out[i].id < out[j].id
	})
	return out
}

// locator returns a function that names where a finding was found (see
// locationsOf), or one that names no location when every finding has the
// same single one: the report's header names it already, as the image of an
// image scan.
func locator(list []findings.Finding) func(findings.Finding) []string {
	names := make([]string, len(list))
	for i, f := range list {
		names[i] = f.Location
	}
	label := labels(names)
	locate := func(f findings.Finding) []string { return locationsOf(f, label) }
	only := ""
	for _, f := range list {
		l := locate(f)
		if len(l) != 1 || (only != "" && l[0] != only) {
			return locate
		}
		only = l[0]
	}
	return func(findings.Finding) []string { return nil }
}

// locationsOf names where f was found: the files of a source scan, relative to
// the scanned directory, or the image by its label.
func locationsOf(f findings.Finding, label map[string]string) []string {
	if f.Location == "source" && len(f.Paths) > 0 {
		out := make([]string, 0, len(f.Paths))
		for _, p := range f.Paths {
			out = append(out, strings.TrimPrefix(p, "/"))
		}
		return out
	}
	return []string{label[f.Location]}
}

// labels names locations for people: an image by the last element of its
// path with the tag, quay.io/fedora/fedora-minimal:44 as fedora-minimal:44,
// and by as many more elements as it takes to tell apart images whose names
// end the same: a/web:1 and b/web:1.
func labels(names []string) map[string]string {
	depth := map[string]int{}
	for _, name := range names {
		depth[name] = 1
	}
	out := map[string]string{}
	for {
		by := map[string][]string{}
		for name, d := range depth {
			out[name] = pathSuffix(name, d)
			by[out[name]] = append(by[out[name]], name)
		}
		longer := false
		for _, same := range by {
			for _, name := range same {
				switch {
				case len(same) == 1:
				case out[name] != pathSuffix(name, depth[name]+1):
					depth[name]++
					longer = true
				default:
					out[name] = name // whole, as two digests of one image
				}
			}
		}
		if !longer {
			return out
		}
	}
}

// pathSuffix shortens an image reference to its last n path elements with
// the tag: quay.io/fedora/fedora-minimal:44 → fedora-minimal:44 for 1.
func pathSuffix(ref string, n int) string {
	if !strings.Contains(ref, "/") {
		return ref
	}
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	parts := strings.Split(ref, "/")
	return strings.Join(parts[max(0, len(parts)-n):], "/")
}

func keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fixText(f findings.Finding) string {
	switch {
	case !f.Shipped:
		return "not shipped"
	case f.Unused != "":
		return "not used"
	case f.Reachability == findings.ReachNotPresent:
		return "not affected"
	case rejected(f):
		return "CVE rejected"
	case f.RPM != "":
		// The package's own fix is upstream's; only an update of the RPM brings
		// it, or for a third-party RPM, a rebuild from a fixed release.
		up := f
		up.RPM, up.ThirdPartyRPM = "", false
		text := fixText(up)
		if v, ok := strings.CutPrefix(text, "fixed in "); ok {
			text = "fixed upstream in " + v
		}
		if f.ThirdPartyRPM {
			return "in third-party RPM " + f.RPM + ", " + text
		}
		return "in RPM " + f.RPM + ", " + text
	case f.FixedIn != "" && f.FixState != findings.FixWontFix:
		if v := releasedFix(f); v != "" {
			return "fixed in " + v
		}
		return "fix not released yet"
	case f.FixState == findings.FixWontFix:
		return "won't fix"
	case f.FixState == findings.FixNone && f.NoDistroFix != "" && f.FixInTesting != "":
		return "no Fedora fix yet, " + f.FixInTesting + " is in testing"
	case f.FixState == findings.FixNone && f.NoDistroFix != "" && f.FixedUpstream != "":
		return "no Fedora fix yet, fixed upstream in " + f.FixedUpstream
	case f.FixState == findings.FixNone && f.NoDistroFix != "":
		return "no Fedora fix yet"
	case f.FixState == findings.FixNone:
		return "no fix yet"
	default:
		return "fix unknown"
	}
}

// displayVersion drops the zero epoch Grype writes before RPM versions:
// 0:2.39-113.el10 → 2.39-113.el10.
// pseudoVersion matches a Go pseudo-version, which names a commit, not a release:
// v1.5.4-0.20240701034020-0a1b2c3d4e5f.
var pseudoVersion = regexp.MustCompile(`[-.]\d{14}-[0-9a-f]{12}$`)

// releasedFix returns the released versions that fix f, without the epoch 0, or
// "" when the only fix is a Go commit that no release contains yet.
func releasedFix(f findings.Finding) string {
	var out []string
	for _, v := range strings.Split(f.FixedIn, ",") {
		v = strings.TrimSpace(v)
		if v == "" || (f.Ecosystem == "go" && pseudoVersion.MatchString(v)) {
			continue
		}
		out = append(out, v)
	}
	return displayVersion(strings.Join(out, ", "))
}

func displayVersion(v string) string {
	parts := strings.Split(v, ", ")
	for i, p := range parts {
		parts[i] = strings.TrimPrefix(p, "0:")
	}
	return strings.Join(parts, ", ")
}

// pageURL returns the page that explains id, the vulnerability d describes:
// while NVD does not have a CVE, its page there says only that.
func pageURL(id string, d findings.Details) string {
	if d.Page != "" {
		return d.Page
	}
	return URL(id)
}

// URL returns a page that explains a vulnerability or advisory id.
func URL(id string) string {
	switch {
	case strings.HasPrefix(id, "CVE-"):
		return "https://nvd.nist.gov/vuln/detail/" + id
	case strings.HasPrefix(id, "GHSA-"):
		return "https://github.com/advisories/" + id
	case strings.HasPrefix(id, "GO-"):
		return "https://pkg.go.dev/vuln/" + id
	case strings.HasPrefix(id, "FEDORA-"):
		return "https://bodhi.fedoraproject.org/updates/" + id
	case strings.HasPrefix(id, "RHSA-"), strings.HasPrefix(id, "RHBA-"), strings.HasPrefix(id, "RHEA-"):
		return "https://access.redhat.com/errata/" + id
	case id == "":
		return ""
	default:
		return "https://osv.dev/vulnerability/" + id
	}
}

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
)

// painter writes colours and links on a terminal and plain text elsewhere.
type painter bool

func (p painter) paint(code, s string) string {
	if !p || s == "" {
		return s
	}
	return code + s + ansiReset
}

// link makes text a terminal hyperlink (OSC 8) to url; terminals without them
// show the text.
func (p painter) link(url, text string) string {
	if !p || url == "" {
		return text
	}
	return "\x1b]8;;" + url + "\x1b\\" + text + linkEnd
}

func severityColor(s findings.Severity) string {
	switch s {
	case findings.Critical:
		return ansiBold + ansiRed
	case findings.High:
		return ansiRed
	case findings.Medium:
		return ansiYellow
	default:
		return ansiDim
	}
}

// Terminal prints, in grm's style: the header, what a source scan read, the
// fix plan, the packages with no fix yet, the vulnerabilities not counted, and
// the result line last. Lines longer than width columns are cut; 0 cuts none.
func Terminal(w io.Writer, color bool, width int, h Header, list []findings.Finding) error {
	h, list = cleanHeader(h), cleanFindings(list)
	p := painter(color)
	var b strings.Builder
	b.WriteString("\n  " + p.paint(ansiBold, h.Title))
	if len(h.Details) > 0 {
		b.WriteString(p.paint(ansiDim, " · "+strings.Join(h.Details, " · ")))
	}
	b.WriteString("\n")
	writeScanned(&b, p, h)
	vs := vulnerabilities(list)
	pl := planOf(vs, list)
	pl.readNeeds(vs, list, needsIn(h.Packages))
	writePlan(&b, p, vs, pl)
	writeNotCounted(&b, p, vs)
	b.WriteString("\n" + resultLine(p, h, Count(list)) + "\n")
	out := b.String()
	if width > 0 {
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			lines[i] = clip(l, width)
		}
		out = strings.Join(lines, "\n")
	}
	if _, err := io.WriteString(w, out); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

// clip cuts a line to width visible columns, ending it with "…", and keeps its
// colour and link escapes whole: a row longer than the terminal would wrap
// onto the next line.
func clip(s string, width int) string {
	if utf8.RuneCountInString(s) <= width {
		return s // no wider than width even with its escapes
	}
	var b strings.Builder
	n := 0
	inLink, inColor := false, false
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			j := escapeEnd(s, i)
			seq := s[i:j]
			switch {
			case strings.HasPrefix(seq, "\x1b]8;;"):
				inLink = seq != linkEnd
			case seq == ansiReset:
				inColor = false
			case strings.HasPrefix(seq, "\x1b["):
				inColor = true
			}
			b.WriteString(seq)
			i = j
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		n++
		if n == width && i+size < len(s) && visibleAfter(s[i+size:]) {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		i += size
	}
	if inLink {
		b.WriteString(linkEnd)
	}
	if inColor {
		b.WriteString(ansiReset)
	}
	return b.String()
}

// linkEnd closes an OSC 8 hyperlink.
const linkEnd = "\x1b]8;;\x1b\\"

// escapeEnd returns the index after the escape sequence that starts at s[i]: a
// CSI sequence such as a colour, or an OSC sequence such as a link.
func escapeEnd(s string, i int) int {
	if i+1 >= len(s) {
		return len(s)
	}
	switch s[i+1] {
	case '[':
		for j := i + 2; j < len(s); j++ {
			if s[j] >= 0x40 && s[j] <= 0x7e {
				return j + 1
			}
		}
	case ']':
		if j := strings.Index(s[i:], "\x1b\\"); j >= 0 {
			return i + j + 2
		}
	default:
		return i + 2
	}
	return len(s)
}

// visibleAfter reports whether s holds any visible text besides escapes.
func visibleAfter(s string) bool {
	for i := 0; i < len(s); {
		if s[i] != '\x1b' {
			return true
		}
		i = escapeEnd(s, i)
	}
	return false
}

// ecosystemOrder lists the Scanned section's groups in order. Ecosystems it does
// not name, such as actions, follow them by name; base images and container
// files come last.
var ecosystemOrder = []string{"rpm", "python", "npm", "go", "rust", "ruby", "php", "java", "dotnet", "dart", "swift", "elixir"}

// ecosystemRank orders the Scanned section's groups.
func ecosystemRank(e string) int {
	switch e {
	case "image":
		return len(ecosystemOrder) + 1
	case "container":
		return len(ecosystemOrder) + 2
	}
	if i := slices.Index(ecosystemOrder, e); i >= 0 {
		return i
	}
	return len(ecosystemOrder)
}

// writeScanned prints what the scan read: each place with what it skipped,
// then the files it found packages in. A scan of directories and repositories
// lists every file; one of a host, images or files gives a line per
// ecosystem, and the HTML report lists their files.
func writeScanned(b *strings.Builder, p painter, h Header) {
	roots, files := h.Roots, h.Files
	if len(roots) == 0 && len(files) == 0 {
		return
	}
	if h.ListFiles {
		files = SourceFiles(roots, files)
	}
	b.WriteString("\n  " + p.paint(ansiBold, "Scanned") + " " + p.paint(ansiDim, scannedText(roots, files, h.ListFiles)) + "\n")
	kindW := 0
	for _, r := range SortRoots(roots) {
		kindW = max(kindW, utf8.RuneCountInString(r.Kind))
	}
	for _, r := range SortRoots(roots) {
		line := "    " + pad(r.Kind, kindW) + "  " + r.Read
		if t := r.SBOMText(); t != "" {
			line += p.paint(ansiDim, " · "+t)
		}
		if len(r.Skipped) > 0 {
			line += p.paint(ansiDim, " · skipped "+SkippedText(r.Skipped, 3))
		}
		b.WriteString(line + "\n")
	}
	if t := ArchiveText(roots); t != "" {
		b.WriteString(p.paint(ansiDim, "    "+pad("", kindW)+"  saved SBOMs: "+t) + "\n")
	}
	if h.ListFiles {
		writeFileLines(b, p, files)
		return
	}
	totals := EcosystemTotals(files)
	ecoW := 0
	for _, t := range totals {
		ecoW = max(ecoW, utf8.RuneCountInString(t.Ecosystem))
	}
	for _, t := range totals {
		b.WriteString("    " + pad(t.Ecosystem, ecoW) + "  " + display.Plural(t.Files, "files") + " · " + display.Plural(t.Packages, "packages") + "\n")
	}
}

// scannedText is the Scanned section's summary: how many places, files and
// packages.
func scannedText(roots []Root, files []File, listed bool) string {
	nFiles, nPkgs := scannedTotals(files, listed)
	text := nFiles + " · " + nPkgs
	if len(roots) > 1 {
		text = display.Plural(len(roots), "locations") + " · " + text
	}
	return text
}

// SourceFiles keeps the files of scanned directories and repositories, the
// ones a directory scan lists: not those of the base images it read.
func SourceFiles(roots []Root, files []File) []File {
	kind := map[string]string{}
	for _, r := range roots {
		kind[r.Location] = r.Kind
	}
	var out []File
	for _, f := range files {
		if k, ok := kind[f.Location]; !ok || k == "source" {
			out = append(out, f)
		}
	}
	return out
}

// SortRoots orders places by kind, the host and sources first, then by
// location.
func SortRoots(roots []Root) []Root {
	rank := map[string]int{"host": 0, "source": 1, "image": 2, "artifact": 3}
	out := slices.Clone(roots)
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank[out[i].Kind], rank[out[j].Kind]; ri != rj {
			return ri < rj
		}
		return out[i].Location < out[j].Location
	})
	return out
}

// SkippedText names the first n skipped paths and counts the rest.
func SkippedText(skipped []string, n int) string {
	if len(skipped) <= n {
		return strings.Join(skipped, ", ")
	}
	return strings.Join(skipped[:n], ", ") + fmt.Sprintf(" and %d more", len(skipped)-n)
}

// EcosystemTotal counts the files and packages of one ecosystem.
type EcosystemTotal struct {
	Ecosystem string
	Files     int
	Packages  int
}

// EcosystemTotals counts files and packages per ecosystem, in the Scanned
// section's order.
func EcosystemTotals(files []File) []EcosystemTotal {
	by := map[string]*EcosystemTotal{}
	for _, f := range files {
		if f.Ecosystem == "image" || f.Ecosystem == "container" {
			continue // a directory scan's references: the images' files count themselves
		}
		t := by[f.Ecosystem]
		if t == nil {
			t = &EcosystemTotal{Ecosystem: f.Ecosystem}
			by[f.Ecosystem] = t
		}
		t.Files += max(f.Files, 1)
		t.Packages += max(f.Packages, 0)
	}
	out := make([]EcosystemTotal, 0, len(by))
	for _, t := range by {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := ecosystemRank(a.Ecosystem), ecosystemRank(b.Ecosystem); ra != rb {
			return ra < rb
		}
		return a.Ecosystem < b.Ecosystem
	})
	return out
}

// writeFileLines lists every file, grouped by ecosystem.
func writeFileLines(b *strings.Builder, p painter, files []File) {
	sorted := append([]File(nil), files...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if ra, rb := ecosystemRank(a.Ecosystem), ecosystemRank(b.Ecosystem); ra != rb {
			return ra < rb
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		return a.Path < b.Path
	})
	ecoW, pathW, countW := 0, 0, 0
	for _, f := range sorted {
		ecoW = max(ecoW, utf8.RuneCountInString(f.Ecosystem))
		pathW = max(pathW, utf8.RuneCountInString(f.Path))
		countW = max(countW, utf8.RuneCountInString(packagesText(f)))
	}
	pathW = min(pathW, 56)
	last := ""
	for _, f := range sorted {
		eco := f.Ecosystem
		if eco == last {
			eco = ""
		}
		last = f.Ecosystem
		mark := "  "
		if f.Warn {
			mark = p.paint(ansiYellow, "! ")
		}
		line := "    " + pad(eco, ecoW) + "  " + mark + pad(f.Path, pathW) + "  " + pad(packagesText(f), countW)
		note := f.Note
		if note != "" {
			if f.Warn {
				note = p.paint(ansiYellow, note)
			} else {
				note = p.paint(ansiDim, note)
			}
			line += "  " + note
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
}

func packagesText(f File) string {
	if f.Packages < 0 {
		return ""
	}
	return display.Plural(f.Packages, "packages")
}

func idText(r row) string {
	s := r.id
	if r.others > 0 {
		s += " +" + strconv.Itoa(r.others) + " more"
	}
	if r.kev {
		s += " KEV"
	}
	return s
}

// where names the ecosystem, the advisory of an RPM fix, NVD data, and the
// locations: files of a source scan or images.
func where(p painter, r row) string {
	parts := []string{r.ecosystem}
	if r.advisory != "" && r.ecosystem == "rpm" {
		parts = append(parts, p.link(URL(r.advisory), r.advisory))
	}
	if r.nvd {
		parts = append(parts, "NVD")
	}
	if len(r.locations) > 0 {
		parts = append(parts, locationText(r))
	}
	return strings.Join(parts, " · ")
}

// locationText names two locations, or the first and how many other files or
// images the finding was also found in.
func locationText(r row) string {
	if len(r.locations) <= 2 {
		return strings.Join(r.locations, ", ")
	}
	noun := "places"
	switch {
	case r.inFiles && !r.inImages:
		noun = "files"
	case r.inImages && !r.inFiles:
		noun = "images"
	}
	return r.locations[0] + " and " + display.Count(len(r.locations)-1) + " other " + noun
}

// resultLine leads with the fixable vulnerabilities, the number to keep at
// 0: the line is green when there are none, also with open ones that have no
// fix yet.
func resultLine(p painter, h Header, c Counts) string {
	text := display.Plural(c.Open, "open vulnerabilities")
	if t := WhereText(h, c); t != "" {
		text += " " + t
	}
	if c.Open > 0 {
		text = FixableText(c) + " · " + text
	}
	var extra []string
	if c.KEV > 0 {
		extra = append(extra, display.Count(c.KEV)+" known exploited")
	}
	if c.NotShipped > 0 {
		extra = append(extra, display.Count(c.NotShipped)+" not shipped")
	}
	if c.NotUsed > 0 {
		extra = append(extra, display.Count(c.NotUsed)+" not used")
	}
	if c.NotPresent > 0 {
		extra = append(extra, display.Count(c.NotPresent)+" not affected (vulnerable code not used)")
	}
	if c.Rejected > 0 {
		extra = append(extra, display.Plural(c.Rejected, "rejected CVEs"))
	}
	if t := HiddenText(h); t != "" {
		extra = append(extra, t)
	}
	if len(extra) > 0 {
		text += " · " + strings.Join(extra, " · ")
	}
	if c.Fixable == 0 {
		return p.paint(ansiBold+ansiGreen, "  ✓ "+text)
	}
	return p.paint(ansiYellow, "  ! "+text)
}

// FixableText counts the fixable vulnerabilities, the changes that fix them
// and those with no fix yet: "53 fixable by 14 changes · 143 with no fix yet".
func FixableText(c Counts) string {
	text := display.Count(c.Fixable) + " fixable"
	if c.Fixable > 0 {
		text += " by " + display.Plural(c.Changes, "changes")
	}
	if c.NoFixYet > 0 {
		text += " · " + display.Count(c.NoFixYet) + " with no fix yet"
	}
	return text
}

func pad(s string, n int) string {
	if utf8.RuneCountInString(s) > n {
		r := []rune(s)
		s = string(r[:max(n-1, 0)]) + "…"
	}
	return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
}

// TSVHeader names the columns of TSV output.
var TSVHeader = []string{"severity", "id", "aliases", "ecosystem", "package", "version", "fixed_in", "fix_state", "advisory", "reachability", "shipped", "open", "kev", "epss", "data", "matchers", "location", "paths", "inventory", "url", "rpm", "fixable"}

// TSV prints one tab-separated row per finding, with a header row, for CI logs
// and pipes. Lists are comma-separated; fields never contain
// control characters, tabs and newlines among them.
func TSV(w io.Writer, list []findings.Finding) error {
	var b strings.Builder
	b.WriteString(strings.Join(TSVHeader, "\t") + "\n")
	for _, f := range list {
		fields := []string{
			strings.ToLower(f.Severity.String()), f.ID, strings.Join(f.Aliases, ","), f.Ecosystem, f.Package, f.Version,
			f.FixedIn, fixState(f), f.Advisory, reach(f), strconv.FormatBool(f.Shipped), strconv.FormatBool(isOpen(f)),
			strconv.FormatBool(f.KEV), strconv.FormatFloat(f.EPSS, 'f', -1, 64), f.Data, strings.Join(f.Matchers, ","), f.Location, strings.Join(f.Paths, ","), f.Inventory, pageURL(f.ID, f.Details), f.RPM,
			strconv.FormatBool(isOpen(f) && fixRoute(f) != ""),
		}
		for i := range fields {
			fields[i] = clean(fields[i])
		}
		b.WriteString(strings.Join(fields, "\t") + "\n")
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write findings: %w", err)
	}
	return nil
}

func fixState(f findings.Finding) string {
	if f.FixState == "" {
		return "unknown"
	}
	return strings.ReplaceAll(f.FixState, " ", "-")
}

func reach(f findings.Finding) string {
	if f.Reachability == "" {
		return "unknown"
	}
	return strings.ReplaceAll(f.Reachability, " ", "-")
}

// clean replaces each control character in s with a space: the C0 and C1
// controls and DEL, so tab, newline and ESC among them, and the bytes of
// invalid UTF-8 with U+FFFD. Package names and paths come from scanned
// files, and an escape sequence in one would act on the terminal that
// prints it, such as writing to its clipboard; a tab or newline would split
// a TSV row.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func cleanAll(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = clean(s)
	}
	return out
}

// cleanFindings returns a copy of list whose names, versions, ids and paths
// are cleaned for printing.
func cleanFindings(list []findings.Finding) []findings.Finding {
	out := make([]findings.Finding, len(list))
	for i, f := range list {
		f.Inventory, f.Location, f.Ecosystem, f.Package, f.Version = clean(f.Inventory), clean(f.Location), clean(f.Ecosystem), clean(f.Package), clean(f.Version)
		f.SourcePackage, f.ID, f.FixedIn, f.Advisory, f.Unused, f.RPM, f.FixedUpstream = clean(f.SourcePackage), clean(f.ID), clean(f.FixedIn), clean(f.Advisory), clean(f.Unused), clean(f.RPM), clean(f.FixedUpstream)
		f.FixInTesting, f.FixOutlook = clean(f.FixInTesting), clean(f.FixOutlook)
		f.Aliases, f.Paths = cleanAll(f.Aliases), cleanAll(f.Paths)
		out[i] = f
	}
	return out
}

// cleanHeader returns a copy of h whose text is cleaned for printing.
func cleanHeader(h Header) Header {
	h.Title, h.Unit = clean(h.Title), clean(h.Unit)
	h.Details, h.Notes, h.Ecosystems = cleanAll(h.Details), cleanAll(h.Notes), cleanAll(h.Ecosystems)
	h.Failures, h.Warnings, h.UnreadBases = cleanAll(h.Failures), cleanAll(h.Warnings), cleanAll(h.UnreadBases)
	roots := make([]Root, len(h.Roots))
	for i, r := range h.Roots {
		r.Location, r.Kind, r.Read, r.SBOM, r.Saved, r.Key, r.Archive = clean(r.Location), clean(r.Kind), clean(r.Read), clean(r.SBOM), clean(r.Saved), clean(r.Key), clean(r.Archive)
		r.Skipped = cleanAll(r.Skipped)
		roots[i] = r
	}
	files := make([]File, len(h.Files))
	for i, f := range h.Files {
		f.Location, f.Dir, f.Path, f.Ecosystem, f.Note = clean(f.Location), clean(f.Dir), clean(f.Path), clean(f.Ecosystem), clean(f.Note)
		files[i] = f
	}
	h.Roots, h.Files = roots, files
	return h
}

// maxSummaryRows keeps the Markdown summary well under CI limits (wakeci keeps
// 64 KB of a job summary).
const maxSummaryRows = 150

// Markdown writes a short summary: the fixable vulnerabilities and those with
// no fix yet by severity, the fix plan and the packages that wait for a fix.
func Markdown(w io.Writer, h Header, list []findings.Finding) error {
	h, list = cleanHeader(h), cleanFindings(list)
	c := Count(list)
	var b strings.Builder
	fmt.Fprintf(&b, "### vsec: %s\n\n", mdEscape(h.Title))
	if len(h.Details) > 0 {
		b.WriteString(mdEscape(strings.Join(h.Details, " · ")) + "\n\n")
	}
	vs := vulnerabilities(list)
	pl := planOf(vs, list)
	pl.readNeeds(vs, list, needsIn(h.Packages))
	fmt.Fprintf(&b, "**Fixable: %s**", display.Count(c.Fixable))
	if c.Fixable > 0 {
		fmt.Fprintf(&b, " by %s", display.Plural(c.Changes, "changes"))
	}
	fmt.Fprintf(&b, " · no fix yet: %s · open: %s\n\n", display.Count(c.NoFixYet), display.Count(c.Open))
	if c.Open > 0 {
		fixable, noFix := map[findings.Severity]int{}, map[findings.Severity]int{}
		for i, r := range vs {
			if pl.change[i] >= 0 {
				fixable[r.severity]++
			} else if pl.wait[i] >= 0 {
				noFix[r.severity]++
			}
		}
		b.WriteString("| Severity | Fixable | No fix yet |\n|---|---:|---:|\n")
		for s := findings.Critical; s >= findings.Unknown; s-- {
			if c.BySeverity[s] > 0 {
				fmt.Fprintf(&b, "| %s | %s | %s |\n", s, display.Count(fixable[s]), display.Count(noFix[s]))
			}
		}
		fmt.Fprintf(&b, "| **Total** | **%s** | **%s** |\n\n", display.Count(c.Fixable), display.Count(c.NoFixYet))
	}
	if len(h.Notes) > 0 {
		for _, n := range h.Notes {
			b.WriteString("- ⚠️ " + mdEscape(n) + "\n")
		}
		b.WriteString("\n")
	}
	if c.NotShipped > 0 || c.NotPresent > 0 || c.NotUsed > 0 || c.Rejected > 0 {
		text := fmt.Sprintf("Not counted: %s not shipped, %s not affected (vulnerable code not used)", display.Count(c.NotShipped), display.Count(c.NotPresent))
		if c.NotUsed > 0 {
			text += fmt.Sprintf(", %s not used on this host", display.Count(c.NotUsed))
		}
		if c.Rejected > 0 {
			text += ", " + display.Plural(c.Rejected, "rejected CVEs")
		}
		b.WriteString(text + ".\n\n")
	}
	if len(h.Ecosystems) > 0 {
		text := "Only " + strings.Join(h.Ecosystems, ", ")
		if t := HiddenText(h); t != "" {
			text += ": " + t
		}
		b.WriteString(mdEscape(text) + ".\n\n")
	}
	if len(h.Roots) > 0 || len(h.Files) > 0 {
		files := h.Files
		if h.ListFiles {
			files = SourceFiles(h.Roots, files)
		}
		fmt.Fprintf(&b, "<details><summary>Scanned: %s</summary>\n\n", mdEscape(scannedText(h.Roots, files, h.ListFiles)))
		if len(h.Roots) > 0 {
			b.WriteString("| Kind | Read | Skipped |\n|---|---|---|\n")
			for _, r := range SortRoots(h.Roots) {
				fmt.Fprintf(&b, "| %s | %s | %s |\n", r.Kind, mdEscape(r.Read), mdEscape(SkippedText(r.Skipped, 10)))
			}
			b.WriteString("\n")
		}
		if h.ListFiles {
			b.WriteString("| Ecosystem | File | Packages | Note |\n|---|---|---:|---|\n")
			for _, f := range files {
				note := f.Note
				if f.Warn {
					note = "⚠️ " + note
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Ecosystem, mdEscape(f.Path), packagesNumber(f), mdEscape(note))
			}
		} else if len(h.Files) > 0 {
			b.WriteString("| Ecosystem | Files | Packages |\n|---|---:|---:|\n")
			for _, t := range EcosystemTotals(h.Files) {
				fmt.Fprintf(&b, "| %s | %s | %s |\n", t.Ecosystem, display.Count(t.Files), display.Count(t.Packages))
			}
		}
		b.WriteString("\n</details>\n\n")
	}
	// One line per change and per package, counting the vulnerabilities as
	// the table above does, so the two agree.
	if len(pl.changes) > 0 {
		fmt.Fprintf(&b, "<details open><summary>Fix plan: %s</summary>\n\n", display.Plural(len(pl.changes), "changes"))
		b.WriteString("| Change | Step | Fixes | Worst | Found in |\n|---|---|---:|---|---|\n")
		for i, ch := range pl.changes {
			if i == maxSummaryRows {
				fmt.Fprintf(&b, "\n%d more in the full output.\n", len(pl.changes)-maxSummaryRows)
				break
			}
			title := mdEscape(ch.title())
			for _, held := range heldBack(ch.neededBy) {
				title += "<br>" + mdEscape(held)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", title, ch.step, display.Count(len(ch.rows)),
				worstText(vs, ch.rows), mdEscape(where(painter(false), groupRow(vs, ch.rows, ch.ecosystem))))
		}
		b.WriteString("\n</details>\n\n")
	}
	if len(pl.waiting) > 0 {
		fmt.Fprintf(&b, "<details><summary>No fix yet: %s</summary>\n\n", display.Plural(len(pl.waiting), "packages"))
		b.WriteString("| Package | Waits for | Vulnerabilities | Worst | Found in |\n|---|---|---:|---|---|\n")
		for i, wt := range pl.waiting {
			if i == maxSummaryRows {
				fmt.Fprintf(&b, "\n%d more in the full output.\n", len(pl.waiting)-maxSummaryRows)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", mdEscape(wt.pkg+" "+wt.version), mdEscape(wt.text()), display.Count(len(wt.rows)),
				worstText(vs, wt.rows), mdEscape(where(painter(false), groupRow(vs, wt.rows, wt.ecosystem))))
		}
		b.WriteString("\n</details>\n\n")
	}
	b.WriteString("\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write summary: %w", err)
	}
	return nil
}

// scannedTotals counts the files and packages the scan found. A listed
// directory scan counts the base images its Containerfiles pull, with their
// packages; otherwise each base image read counts its own files.
func scannedTotals(files []File, listed bool) (string, string) {
	n, images, pkgs := 0, 0, 0
	for _, f := range files {
		switch {
		case f.Ecosystem == "image" && listed:
			images++
		case f.Ecosystem == "image" || f.Ecosystem == "container":
			continue // the base images read count their own files
		default:
			n += max(f.Files, 1)
		}
		pkgs += max(f.Packages, 0)
	}
	text := display.Plural(n, "files")
	if images > 0 {
		text += ", " + display.Plural(images, "base images")
	}
	return text, display.Plural(pkgs, "packages")
}

func packagesNumber(f File) string {
	if f.Packages < 0 {
		return ""
	}
	return display.Count(f.Packages)
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "\n", " ").Replace(s)
}

// SummaryFiles lists the CI summary files to append to: wakeci's $WAKE_SUMMARY
// and GitHub Actions' $GITHUB_STEP_SUMMARY.
func SummaryFiles() []string {
	var out []string
	for _, name := range []string{"WAKE_SUMMARY", "GITHUB_STEP_SUMMARY"} {
		if p := os.Getenv(name); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// AppendSummary appends a Markdown summary to every CI summary file. Several
// tasks of one job may write to the same file, so it appends.
func AppendSummary(h Header, list []findings.Finding) error {
	return appendSummary(func(w io.Writer) error { return Markdown(w, h, list) })
}

// appendSummary appends what write writes to every CI summary file.
func appendSummary(write func(io.Writer) error) error {
	for _, path := range SummaryFiles() {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return fmt.Errorf("open CI summary %s: %w", path, err)
		}
		if err := write(f); err != nil {
			return fmt.Errorf("%w; close: %v", err, f.Close())
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("write CI summary %s: %w", path, err)
		}
	}
	return nil
}
