// Package report prints findings: grouped by severity on a terminal, as
// tab-separated rows for CI and pipes, and as a Markdown summary for CI pages.
package report

import (
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jsnjack/secscan/internal/display"
	"github.com/jsnjack/secscan/internal/findings"
)

// Header describes what the findings belong to.
type Header struct {
	Title   string   // product and release, directory, or image
	Details []string // commit, image count, snapshot, saved or not
	Unit    string   // what locations are, such as "locations"; "" leaves the count out
	Notes   []string // failures and warnings, listed in the CI summary
	Files   []File   // what a source scan read, for the Scanned section
}

// File is one file or base image a source scan found.
type File struct {
	Path      string // relative to the scanned directory, or an image reference
	Ecosystem string // python, npm, go, …, image for a base image, container
	Packages  int    // packages read from it; -1 when it is not read itself
	Note      string // what else to know, such as the manifests a lockfile pins
	Warn      bool   // its dependencies are not checked, or it could not be read
}

// Counts summarises a list of findings.
type Counts struct {
	Open       int // shipped and possibly reached
	BySeverity map[findings.Severity]int
	NotShipped int
	NotPresent int // Go code not present
	Locations  int // locations with open findings
	KEV        int
	Fixable    int // open findings with a fixed version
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

// Count counts open findings by severity and the findings that are not open.
func Count(list []findings.Finding) Counts {
	c := Counts{BySeverity: map[findings.Severity]int{}}
	locations := map[string]bool{}
	for _, f := range list {
		switch {
		case !f.Shipped:
			c.NotShipped++
		case f.Reachability == findings.ReachNotPresent:
			c.NotPresent++
		default:
			c.Open++
			c.BySeverity[f.Severity]++
			locations[f.Location] = true
			if f.KEV {
				c.KEV++
			}
			if f.FixState == findings.FixAvailable && f.FixedIn != "" {
				c.Fixable++
			}
		}
	}
	c.Locations = len(locations)
	return c
}

// row is one printed line: a package version and a vulnerability, for RPMs all
// the ids of one advisory, or all the open vulnerabilities of a package that
// have no fix, across every location it was found in.
type row struct {
	severity  findings.Severity
	pkg       string
	version   string
	id        string
	others    int
	fix       string
	ecosystem string
	advisory  string
	nvd       bool
	locations []string
	open      bool
	kev       bool
}

// noFix reports whether f is open and its vendor has no fix, or will not fix it.
func noFix(f findings.Finding) bool {
	return f.Open() && (f.FixState == findings.FixNone || f.FixState == findings.FixWontFix)
}

func rows(list []findings.Finding) []row {
	locate := locator(list)
	index := map[string]int{}
	ids := map[int]map[string]bool{}
	locs := map[int]map[string]bool{}
	wontFix := map[int]int{}
	var out []row
	for _, f := range list {
		group := f.ID
		switch {
		case noFix(f):
			group = "no fix\x00" + f.Severity.String()
		case f.Advisory != "" && f.Ecosystem == "rpm":
			group = f.Advisory
		}
		key := f.Ecosystem + "\x00" + f.Package + "\x00" + f.Version + "\x00" + group
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			ids[i], locs[i] = map[string]bool{}, map[string]bool{}
			r := row{severity: f.Severity, pkg: f.Package, version: f.Version, id: f.ID, fix: fixText(f), ecosystem: f.Ecosystem}
			if !noFix(f) {
				r.advisory = f.Advisory
			}
			out = append(out, r)
		}
		r := &out[i]
		if !ids[i][f.ID] && f.FixState == findings.FixWontFix {
			wontFix[i]++
		}
		ids[i][f.ID] = true
		for _, l := range locate(f) {
			locs[i][l] = true
		}
		r.severity = max(r.severity, f.Severity)
		r.open = r.open || f.Open()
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
		r.locations = keys(locs[i])
		if strings.HasPrefix(r.fix, "no fix") || r.fix == "won't fix" {
			switch n := wontFix[i]; {
			case n == len(all):
				r.fix = "won't fix"
			case n > 0:
				r.fix = fmt.Sprintf("no fix yet · %d won't fix", n)
			default:
				r.fix = "no fix yet"
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].severity != out[j].severity {
			return out[i].severity > out[j].severity
		}
		if out[i].open != out[j].open {
			return out[i].open
		}
		if fi, fj := strings.HasPrefix(out[i].fix, "→"), strings.HasPrefix(out[j].fix, "→"); fi != fj {
			return fi
		}
		if out[i].pkg != out[j].pkg {
			return out[i].pkg < out[j].pkg
		}
		return out[i].id < out[j].id
	})
	return out
}

// locator returns locationsOf, or a function that names no location when every
// finding has the same single one: the report's header names it already, as the
// image of an image scan.
func locator(list []findings.Finding) func(findings.Finding) []string {
	only := ""
	for _, f := range list {
		l := locationsOf(f)
		if len(l) != 1 || (only != "" && l[0] != only) {
			return locationsOf
		}
		only = l[0]
	}
	return func(findings.Finding) []string { return nil }
}

// locationsOf names where f was found: the files of a source scan, relative to
// the scanned directory, or the image.
func locationsOf(f findings.Finding) []string {
	if f.Location == "source" && len(f.Paths) > 0 {
		out := make([]string, 0, len(f.Paths))
		for _, p := range f.Paths {
			out = append(out, strings.TrimPrefix(p, "/"))
		}
		return out
	}
	return []string{shortRef(f.Location)}
}

// shortRef shortens an image reference to its last path element with the tag:
// quay.io/fedora/fedora-minimal:44 → fedora-minimal:44.
func shortRef(ref string) string {
	if !strings.Contains(ref, "/") {
		return ref
	}
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	return ref[strings.LastIndex(ref, "/")+1:]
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
	case f.Reachability == findings.ReachNotPresent:
		return "not affected"
	case f.FixedIn != "" && f.FixState != findings.FixWontFix:
		return "→ " + displayVersion(f.FixedIn)
	case f.FixState == findings.FixWontFix:
		return "won't fix"
	case f.FixState == findings.FixNone:
		return "no fix yet"
	default:
		return "fix unknown"
	}
}

// displayVersion drops the zero epoch Grype writes before RPM versions:
// 0:2.39-113.el10 → 2.39-113.el10.
func displayVersion(v string) string {
	parts := strings.Split(v, ", ")
	for i, p := range parts {
		parts[i] = strings.TrimPrefix(p, "0:")
	}
	return strings.Join(parts, ", ")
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
// findings grouped by severity, the upgrades that fix the most, and the result
// line last. Lines longer than width columns are cut; 0 cuts none.
func Terminal(w io.Writer, color bool, width int, h Header, list []findings.Finding) error {
	p := painter(color)
	var b strings.Builder
	b.WriteString("\n  " + p.paint(ansiBold, h.Title))
	if len(h.Details) > 0 {
		b.WriteString(p.paint(ansiDim, " · "+strings.Join(h.Details, " · ")))
	}
	b.WriteString("\n")
	writeScanned(&b, p, h.Files)
	rs := rows(list)
	pkgW, idW, fixW := 0, 0, 0
	for _, r := range rs {
		pkgW = max(pkgW, utf8.RuneCountInString(r.pkg+" "+r.version))
		idW = max(idW, utf8.RuneCountInString(idText(r)))
		fixW = max(fixW, utf8.RuneCountInString(r.fix))
	}
	pkgW, idW, fixW = min(pkgW, 44), min(idW, 30), min(fixW, 26)
	sections := map[findings.Severity][]row{}
	for _, r := range rs {
		sections[r.severity] = append(sections[r.severity], r)
	}
	for s := findings.Critical; s >= findings.Unknown; s-- {
		group := sections[s]
		if len(group) == 0 {
			continue
		}
		b.WriteString("\n  " + p.paint(severityColor(s), s.String()) + " " + display.Count(len(group)) + "\n")
		for _, r := range group {
			id := p.link(URL(r.id), idText(r))
			id += strings.Repeat(" ", max(0, idW-utf8.RuneCountInString(idText(r))))
			line := "    " + pad(r.pkg+" "+r.version, pkgW) + "  " + id + "  " + pad(r.fix, fixW) + "  " + where(p, r)
			if !r.open {
				line = p.paint(ansiDim, line)
			}
			b.WriteString(line + "\n")
		}
	}
	writeFixFirst(&b, p, list)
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
var ecosystemOrder = []string{"python", "npm", "go", "rust", "ruby", "php", "java", "dotnet", "dart", "swift", "elixir"}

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

// writeScanned prints what a source scan read, grouped by ecosystem.
func writeScanned(b *strings.Builder, p painter, files []File) {
	if len(files) == 0 {
		return
	}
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
	nFiles, nPkgs := scannedTotals(files)
	b.WriteString("\n  " + p.paint(ansiBold, "Scanned") + " " + p.paint(ansiDim, nFiles+" · "+nPkgs) + "\n")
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

// upgrade is one package upgrade and the open findings it fixes.
type upgrade struct {
	ecosystem string
	pkg       string
	version   string
	target    string
	where     []string // locations, the same for every finding of the upgrade
	counts    map[findings.Severity]int
	total     int
	top       findings.Severity
}

// maxUpgrades bounds the Fix first section.
const maxUpgrades = 10

// upgrades groups the open findings with a fixed version by package version and
// location, and picks the lowest version that fixes them all: the highest of
// their fixed versions.
func upgrades(list []findings.Finding) []*upgrade {
	locate := locator(list)
	byKey := map[string]*upgrade{}
	var out []*upgrade
	for _, f := range list {
		if !f.Open() || f.FixState != findings.FixAvailable || f.FixedIn == "" {
			continue
		}
		where := locate(f)
		key := f.Ecosystem + "\x00" + f.Package + "\x00" + f.Version + "\x00" + strings.Join(where, "\x00")
		u := byKey[key]
		if u == nil {
			u = &upgrade{ecosystem: f.Ecosystem, pkg: f.Package, version: f.Version, where: where, counts: map[findings.Severity]int{}}
			byKey[key] = u
			out = append(out, u)
		}
		for _, v := range strings.Split(f.FixedIn, ",") {
			v = displayVersion(strings.TrimSpace(v))
			if u.target == "" || compareVersions(v, u.target) > 0 {
				u.target = v
			}
		}
		u.counts[f.Severity]++
		u.total++
		u.top = max(u.top, f.Severity)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].top != out[j].top {
			return out[i].top > out[j].top
		}
		if out[i].total != out[j].total {
			return out[i].total > out[j].total
		}
		return out[i].pkg < out[j].pkg
	})
	return out
}

// writeFixFirst prints the upgrades that fix the most severe findings.
func writeFixFirst(b *strings.Builder, p painter, list []findings.Finding) {
	ups := upgrades(list)
	if len(ups) == 0 {
		return
	}
	shown := ups[:min(len(ups), maxUpgrades)]
	upW, fixW := 0, 0
	for _, u := range shown {
		upW = max(upW, utf8.RuneCountInString(upgradeText(u)))
		fixW = max(fixW, utf8.RuneCountInString(fixesText(u)))
	}
	upW = min(upW, 60)
	b.WriteString("\n  " + p.paint(ansiBold, "Fix first") + "\n")
	for _, u := range shown {
		b.WriteString("    " + pad(upgradeText(u), upW) + "  " + pad(fixesText(u), fixW) + "  " + p.paint(ansiDim, upgradeWhere(u)) + "\n")
	}
	if n := len(ups) - len(shown); n > 0 {
		b.WriteString(p.paint(ansiDim, fmt.Sprintf("    and %d more upgrades\n", n)))
	}
}

// upgradeWhere names the ecosystem and the locations of an upgrade.
func upgradeWhere(u *upgrade) string {
	if len(u.where) == 0 {
		return u.ecosystem
	}
	return u.ecosystem + " · " + locationText(u.where)
}

func upgradeText(u *upgrade) string {
	return u.pkg + " " + u.version + " → " + u.target
}

func fixesText(u *upgrade) string {
	var parts []string
	for s := findings.Critical; s >= findings.Unknown; s-- {
		if n := u.counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(s.String())))
		}
	}
	return "fixes " + strings.Join(parts, ", ")
}

// compareVersions compares two versions part by part, numbers as numbers, with an
// RPM epoch first: good enough to pick the highest of several fixed versions of
// one package.
func compareVersions(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		return cmpInt(ea, eb)
	}
	pa, pb := versionParts(ra), versionParts(rb)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, y := pa[i], pb[i]
		nx, errX := strconv.Atoi(x)
		ny, errY := strconv.Atoi(y)
		switch {
		case errX == nil && errY == nil:
			if nx != ny {
				return cmpInt(nx, ny)
			}
		case x != y:
			return strings.Compare(x, y)
		}
	}
	return cmpInt(len(pa), len(pb))
}

func splitEpoch(v string) (int, string) {
	v = strings.TrimPrefix(v, "v")
	if e, rest, ok := strings.Cut(v, ":"); ok {
		if n, err := strconv.Atoi(e); err == nil {
			return n, rest
		}
	}
	return 0, v
}

func versionParts(v string) []string {
	var parts []string
	start := 0
	for i := 1; i <= len(v); i++ {
		if i == len(v) || isDigit(v[i]) != isDigit(v[i-1]) {
			if part := strings.Trim(v[start:i], ".-_+~"); part != "" {
				parts = append(parts, part)
			}
			start = i
		}
	}
	return parts
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func idText(r row) string {
	s := r.id
	if r.others > 0 {
		s += " +" + strconv.Itoa(r.others)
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
		parts = append(parts, locationText(r.locations))
	}
	return strings.Join(parts, " · ")
}

// locationText names two locations, or the first and how many more there are.
func locationText(locations []string) string {
	if len(locations) > 2 {
		return locations[0] + fmt.Sprintf(" and %d more", len(locations)-1)
	}
	return strings.Join(locations, ", ")
}

func resultLine(p painter, h Header, c Counts) string {
	text := display.Plural(c.Open, "open findings")
	if h.Unit != "" && c.Open > 0 {
		unit := h.Unit
		if c.Locations == 1 {
			unit = strings.TrimSuffix(unit, "s")
		}
		text += " in " + display.Count(c.Locations) + " " + unit
	}
	var extra []string
	if c.Fixable > 0 {
		extra = append(extra, display.Count(c.Fixable)+" with a fix")
	}
	if c.KEV > 0 {
		extra = append(extra, display.Count(c.KEV)+" known exploited")
	}
	if c.NotShipped > 0 {
		extra = append(extra, display.Count(c.NotShipped)+" not shipped")
	}
	if c.NotPresent > 0 {
		extra = append(extra, display.Count(c.NotPresent)+" not affected (vulnerable code not used)")
	}
	if len(extra) > 0 {
		text += " · " + strings.Join(extra, " · ")
	}
	if c.Open == 0 {
		return p.paint(ansiBold+ansiGreen, "  ✓ "+text)
	}
	return p.paint(ansiYellow, "  ! "+text)
}

func pad(s string, n int) string {
	if utf8.RuneCountInString(s) > n {
		r := []rune(s)
		s = string(r[:max(n-1, 0)]) + "…"
	}
	return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
}

// TSVHeader names the columns of TSV output.
var TSVHeader = []string{"severity", "id", "aliases", "ecosystem", "package", "version", "fixed_in", "fix_state", "advisory", "reachability", "shipped", "open", "kev", "epss", "data", "matchers", "location", "paths", "inventory", "url"}

// TSV prints one tab-separated row per finding, with a header row, for CI logs
// and pipes. Lists are comma-separated; fields never contain tabs or newlines.
func TSV(w io.Writer, list []findings.Finding) error {
	var b strings.Builder
	b.WriteString(strings.Join(TSVHeader, "\t") + "\n")
	for _, f := range list {
		fields := []string{
			strings.ToLower(f.Severity.String()), f.ID, strings.Join(f.Aliases, ","), f.Ecosystem, f.Package, f.Version,
			f.FixedIn, fixState(f), f.Advisory, reach(f), strconv.FormatBool(f.Shipped), strconv.FormatBool(f.Open()),
			strconv.FormatBool(f.KEV), strconv.FormatFloat(f.EPSS, 'f', -1, 64), f.Data, strings.Join(f.Matchers, ","), f.Location, strings.Join(f.Paths, ","), f.Inventory, URL(f.ID),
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

func clean(s string) string {
	return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(s)
}

// maxSummaryRows keeps the Markdown summary well under CI limits (wakeci keeps
// 64 KB of a job summary).
const maxSummaryRows = 150

// Markdown writes a short summary: counts by severity and the open critical and
// high findings.
func Markdown(w io.Writer, h Header, list []findings.Finding) error {
	c := Count(list)
	var b strings.Builder
	fmt.Fprintf(&b, "### secscan: %s\n\n", mdEscape(h.Title))
	if len(h.Details) > 0 {
		b.WriteString(mdEscape(strings.Join(h.Details, " · ")) + "\n\n")
	}
	b.WriteString("| Severity | Open |\n|---|---:|\n")
	for s := findings.Critical; s >= findings.Unknown; s-- {
		if n := c.BySeverity[s]; n > 0 {
			fmt.Fprintf(&b, "| %s | %s |\n", s, display.Count(n))
		}
	}
	fmt.Fprintf(&b, "| **Total** | **%s** |\n\n", display.Count(c.Open))
	if c.Fixable > 0 {
		fmt.Fprintf(&b, "%s of them with a fix.\n\n", display.Count(c.Fixable))
	}
	if len(h.Notes) > 0 {
		for _, n := range h.Notes {
			b.WriteString("- ⚠️ " + mdEscape(n) + "\n")
		}
		b.WriteString("\n")
	}
	if c.NotShipped > 0 || c.NotPresent > 0 {
		fmt.Fprintf(&b, "Not counted: %s not shipped, %s not affected (vulnerable code not used).\n\n", display.Count(c.NotShipped), display.Count(c.NotPresent))
	}
	if len(h.Files) > 0 {
		files, pkgs := scannedTotals(h.Files)
		fmt.Fprintf(&b, "<details><summary>Scanned: %s</summary>\n\n", mdEscape(files+" · "+pkgs))
		b.WriteString("| Ecosystem | File | Packages | Note |\n|---|---|---:|---|\n")
		for _, f := range h.Files {
			note := f.Note
			if f.Warn {
				note = "⚠️ " + note
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Ecosystem, mdEscape(f.Path), packagesNumber(f), mdEscape(note))
		}
		b.WriteString("\n</details>\n\n")
	}
	if ups := upgrades(list); len(ups) > 0 {
		fmt.Fprintf(&b, "<details><summary>Fix first (%d upgrades)</summary>\n\n", len(ups))
		b.WriteString("| Upgrade | Fixes | Where |\n|---|---|---|\n")
		for _, u := range ups[:min(len(ups), maxSummaryRows)] {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", mdEscape(upgradeText(u)), fixesText(u), mdEscape(upgradeWhere(u)))
		}
		b.WriteString("\n</details>\n\n")
	}
	var top []row
	for _, r := range rows(list) {
		if r.open && r.severity >= findings.High {
			top = append(top, r)
		}
	}
	if len(top) > 0 {
		fmt.Fprintf(&b, "<details><summary>Critical and high findings (%d)</summary>\n\n", len(top))
		b.WriteString("| Severity | Package | Id | Fix | Where |\n|---|---|---|---|---|\n")
		for i, r := range top {
			if i == maxSummaryRows {
				fmt.Fprintf(&b, "\n%d more in the full output.\n", len(top)-maxSummaryRows)
				break
			}
			id := mdEscape(idText(r))
			if u := URL(r.id); u != "" {
				id = "[" + id + "](" + u + ")"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.severity, mdEscape(r.pkg+" "+r.version), id, mdEscape(r.fix), mdEscape(where(painter(false), r)))
		}
		b.WriteString("\n</details>\n")
	}
	b.WriteString("\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write summary: %w", err)
	}
	return nil
}

// scannedTotals counts the files and base images a source scan found and the
// packages read from them.
func scannedTotals(files []File) (string, string) {
	n, images, pkgs := 0, 0, 0
	for _, f := range files {
		switch f.Ecosystem {
		case "image":
			images++
		case "container":
			continue
		default:
			n++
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
	for _, path := range SummaryFiles() {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return fmt.Errorf("open CI summary %s: %w", path, err)
		}
		if err := Markdown(f, h, list); err != nil {
			return fmt.Errorf("%w; close: %v", err, f.Close())
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("write CI summary %s: %w", path, err)
		}
	}
	return nil
}
