package report

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Page holds what the HTML report shows beside the findings.
type Page struct {
	Generated time.Time
	Version   string               // vsec's version, for the footer
	FirstSeen map[string]time.Time // Finding.Key → first seen in the findings history
	Policy    findings.Policy      // EPSS from which exploitation is likely, deadlines, exposure
	Kinds     map[string]string    // location → inventory kind (image, source, artifact) of scans not saved
	// Targets are the targets as typed, for the vsec explain command the
	// page offers for a vulnerability no row shows.
	Targets []string
	// Records and SetAside are the evidence of a scan that kept all of it
	// (scan.KeepAll), from which the page answers a search for a
	// vulnerability no row shows; Data is when its data was taken.
	Records  []findings.Record
	SetAside []findings.SetAside
	Data     time.Time
	// ThirdParty are the places' RPMs their distribution did not build,
	// which qualify an answer that a vulnerability affects none of them.
	ThirdParty []ThirdPartyRPM
}

//go:embed page.html
var pageHTML string

//go:embed page.css
var pageCSS string

//go:embed page.js
var pageJS string

var pageTemplate = template.Must(template.New("page").Parse(pageHTML))

// HTML writes the findings as one self-contained page: its styles, script and
// data are inline, and it loads nothing from the network. The script renders
// every name from the data as text, never as markup, because package names
// and paths come from the scanned images and files.
func HTML(w io.Writer, h Header, list []findings.Finding, p Page) error {
	d := pageDataOf(h, list, p)
	lookup, err := packedLookup(p, list, h.Unit)
	if err != nil {
		return err
	}
	d.Lookup = lookup
	return writePage(w, h.Title, d)
}

// writePage writes a page of the HTML report with its data.
func writePage(w io.Writer, title string, d pageData) error {
	data, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("encode report data: %w", err)
	}
	err = pageTemplate.Execute(w, struct {
		Title string
		CSS   template.CSS
		JS    template.JS
		Data  template.JS
	}{
		Title: title,
		CSS:   template.CSS(pageCSS), //nolint:gosec // embedded at build time, not data
		JS:    template.JS(pageJS),   //nolint:gosec // embedded at build time, not data
		Data:  template.JS(data),     //nolint:gosec // json.Marshal escapes <, > and & for a script element
	})
	if err != nil {
		return fmt.Errorf("write HTML report: %w", err)
	}
	return nil
}

type pageData struct {
	Title     string            `json:"title"`
	Details   []string          `json:"details"`
	Notes     []string          `json:"notes,omitempty"`
	Unit      string            `json:"unit,omitempty"`
	Generated string            `json:"generated"`
	Version   string            `json:"version,omitempty"`
	Counts    pageCounts        `json:"counts"`
	Rows      []pageRow         `json:"rows"`
	Locations []pageLocation    `json:"locations"`
	Roots     []Root            `json:"roots,omitempty"`
	Files     []File            `json:"files,omitempty"`
	Packages  *pagePackages     `json:"packages,omitempty"`
	URLs      map[string]string `json:"urls"`
	Policy    pagePolicy        `json:"policy"`
	// Ecosystems are the ecosystems the page opens with, from --ecosystem.
	Ecosystems []string `json:"ecosystems,omitempty"`
	// Diff makes the page a comparison of two scans: see DiffHTML.
	Diff *pageDiff `json:"diff,omitempty"`
	// Targets and Lookup answer a search for a vulnerability no row shows:
	// Lookup is a pageLookup, packed by packedLookup.
	Targets []string `json:"targets,omitempty"`
	Lookup  string   `json:"lookup,omitempty"`
	// The fix plan and the packages with no fix yet, as planOf orders them;
	// each open row names its entry.
	Plan  []pageChange `json:"plan,omitempty"`
	NoFix []pageNoFix  `json:"nofix,omitempty"`
}

// pageDiff names the two sides of a comparison and counts its changes.
type pageDiff struct {
	A       pageSide `json:"a"`
	B       pageSide `json:"b"`
	Matched string   `json:"matched"`
	Fixed   int      `json:"fixed"`
	New     int      `json:"new"`
	Open    int      `json:"open"`
}

type pageSide struct {
	Title   string   `json:"title"`
	Details []string `json:"details,omitempty"`
}

// pagePolicy shows the settings in force: the EPSS from which the page counts
// exploitation as likely, the deadlines and each image's exposure.
type pagePolicy struct {
	EPSS      float64           `json:"epss"`
	Deadlines map[string]int    `json:"deadlines,omitempty"` // severity → days
	Exposure  map[string]string `json:"exposure,omitempty"`
}

type pageCounts struct {
	Open       int            `json:"open"`
	BySeverity map[string]int `json:"by_severity"`
	KEV        int            `json:"kev"`
	Fixable    int            `json:"fixable"`
	NotShipped int            `json:"not_shipped"`
	NotUsed    int            `json:"not_used,omitempty"`
	NotPresent int            `json:"not_present"`
	Rejected   int            `json:"rejected"` // rows whose CVE was rejected
	Locations  int            `json:"locations"`
	Overdue    int            `json:"overdue"` // open rows past their deadline
}

// pageRow is a row of the terminal table, with the findings it stands for.
type pageRow struct {
	Severity     string        `json:"severity"`
	SeverityFrom string        `json:"severity_from,omitempty"` // who rated the severity: Debian, GitHub, NVD, …
	Package      string        `json:"package"`
	Version      string        `json:"version"`
	Ecosystem    string        `json:"ecosystem"`
	Packages     []string      `json:"packages,omitempty"` // the other binary packages of its source package
	ID           string        `json:"id"`
	IDs          []string      `json:"ids"` // every id of its findings, ID first
	Status       string        `json:"status"`
	State        string        `json:"state"` // open, not-shipped, not-used or not-affected
	Fixable      bool          `json:"fixable,omitempty"`
	FixRoute     string        `json:"fix_route,omitempty"` // rebuild, patch, minor, major or upgrade
	FixTo        string        `json:"fix_to,omitempty"`    // the fixed version FixRoute leads to
	Plan         *int          `json:"plan,omitempty"`      // its change in the fix plan
	NoFix        *int          `json:"nofix,omitempty"`     // its package in the list with no fix yet
	Reach        string        `json:"reach,omitempty"`     // govulncheck's strongest reachability of its open findings
	Affected     string        `json:"affected"`            // how strongly the product is affected: see affectedOf
	FixDate      string        `json:"fix_date,omitempty"`  // when the fix was released
	KEV          bool          `json:"kev,omitempty"`
	EPSS         float64       `json:"epss,omitempty"`
	Advisory     string        `json:"advisory,omitempty"`
	NoDistroFix  string        `json:"no_distro_fix,omitempty"` // who names it for an RPM its distribution has not fixed yet
	NVD          bool          `json:"nvd,omitempty"`
	Due          string        `json:"due,omitempty"`      // the earliest deadline of its open findings
	DueDays      int           `json:"due_days,omitempty"` // days left until Due; negative when overdue
	Overdue      bool          `json:"overdue,omitempty"`
	Details      pageDetails   `json:"details"`
	Found        []pageFound   `json:"found"`     // where, by kind: repository files, images, other files
	Kinds        []string      `json:"kinds"`     // the kinds of scan that found it: repo, image, file
	Locations    []string      `json:"locations"` // inventories: "source" or an image
	Findings     []pageFinding `json:"findings"`
	// In a comparison: fixed, new or open, the package's versions in A → B,
	// and why it is not open on the other side.
	Change   string `json:"change,omitempty"`
	Versions string `json:"versions,omitempty"`
	Note     string `json:"note,omitempty"`
}

// pageDetails describe the row's vulnerability, for its expanded view.
type pageDetails struct {
	Description string   `json:"description,omitempty"`
	CVSS        string   `json:"cvss,omitempty"`
	CVSSScore   float64  `json:"cvss_score,omitempty"`
	CVSSSource  string   `json:"cvss_source,omitempty"`
	Access      string   `json:"access,omitempty"`     // who can attack, from the CVSS vector: "remote, unauthenticated"
	Conditions  []string `json:"conditions,omitempty"` // what else the attack needs or reaches: "hard to exploit"
	CIA         []string `json:"cia,omitempty"`        // confidentiality, integrity, availability: high, low or none
	CWEs        []string `json:"cwes,omitempty"`       // "CWE-400 Uncontrolled resource consumption"
	Percentile  float64  `json:"epss_percentile,omitempty"`
	KEVAdded    string   `json:"kev_added,omitempty"`
	KEVDue      string   `json:"kev_due,omitempty"`
	Ransomware  bool     `json:"ransomware,omitempty"`
	Status      string   `json:"status,omitempty"` // rejected, disputed or analyzing
}

type pageFinding struct {
	Location     string   `json:"location"`
	Package      string   `json:"package"`
	ID           string   `json:"id"`
	Paths        []string `json:"paths,omitempty"`
	Status       string   `json:"status"`
	Matchers     []string `json:"matchers,omitempty"`
	Data         string   `json:"data,omitempty"`
	Reachability string   `json:"reachability,omitempty"`
	KEV          bool     `json:"kev,omitempty"`
	EPSS         float64  `json:"epss,omitempty"`
	FirstSeen    string   `json:"first_seen,omitempty"`
	Exposure     string   `json:"exposure,omitempty"`
	Due          string   `json:"due,omitempty"`
}

// pageLocation counts one inventory's open rows by severity.
// pageFound lists where one kind of scan found a row: the files of a
// repository, or images.
type pageFound struct {
	Kind  string   `json:"kind"` // repo, image or file
	Where []string `json:"where"`
}

type pageLocation struct {
	Name       string         `json:"name"`
	Label      string         `json:"label"`
	Kind       string         `json:"kind"` // repo, image or file
	Open       int            `json:"open"`
	Fixable    int            `json:"fixable"`
	BySeverity map[string]int `json:"by_severity"`
	KEV        int            `json:"kev,omitempty"`
	Exposure   string         `json:"exposure,omitempty"`
}

func severityKey(s findings.Severity) string { return strings.ToLower(s.String()) }

func pageDataOf(h Header, list []findings.Finding, p Page) pageData {
	// The cards count rows, as the tabs, chips and risk map do, so every
	// number on the page matches rows a reader can see.
	c := Count(list)
	d := pageData{
		Title:     h.Title,
		Details:   h.Details,
		Notes:     h.Notes,
		Unit:      h.Unit,
		Generated: p.Generated.UTC().Format("2006-01-02 15:04 UTC"),
		Version:   p.Version,
		Counts: pageCounts{
			Open: c.Open, KEV: c.KEV, Fixable: c.Fixable, NotShipped: c.NotShipped, NotUsed: c.NotUsed,
			NotPresent: c.NotPresent, Rejected: c.Rejected, Locations: c.Locations, BySeverity: map[string]int{},
		},
		Rows:       []pageRow{},
		Locations:  []pageLocation{},
		URLs:       map[string]string{},
		Policy:     pagePolicy{EPSS: p.Policy.EPSS, Exposure: p.Policy.Exposure},
		Ecosystems: h.Ecosystems,
		Targets:    p.Targets,
	}
	for s, n := range c.BySeverity {
		d.Counts.BySeverity[severityKey(s)] = n
	}
	for s, days := range p.Policy.Deadlines {
		if d.Policy.Deadlines == nil {
			d.Policy.Deadlines = map[string]int{}
		}
		d.Policy.Deadlines[severityKey(s)] = days
	}
	link := func(id string) {
		if u := URL(id); u != "" {
			d.URLs[id] = u
		}
	}
	today := p.Generated.UTC().Truncate(24 * time.Hour)
	locate := locator(list)
	// One row per vulnerability, so each shows its own impact: the page
	// filters and sorts, so it need not group those without a fix. The binary
	// packages of one source package share a row, as one update fixes them.
	vs := vulnerabilities(list)
	pl := planOf(vs, list)
	pl.readNeeds(vs, list, h.Packages)
	for _, c := range pl.changes {
		pc := pageChange{Title: c.title(), Ecosystem: c.ecosystem, Package: c.pkg, To: c.to, Step: c.step, RPM: c.rpm, HeldBy: c.heldBack()}
		for _, n := range c.neededBy {
			pc.NeededBy = append(pc.NeededBy, n.pkg+" "+n.version)
		}
		d.Plan = append(d.Plan, pc)
	}
	for _, w := range pl.waiting {
		d.NoFix = append(d.NoFix, pageNoFix{Package: w.pkg, Version: w.version, Packages: w.pkgs, Ecosystem: w.ecosystem, WaitsFor: w.text()})
	}
	for i, r := range vs {
		pr := pageRow{
			Severity: severityKey(r.severity), Package: r.pkg, Version: displayVersion(r.version),
			Ecosystem: r.ecosystem, Packages: r.pkgs, ID: r.id, Status: r.fix, KEV: r.kev,
			Advisory: r.advisory, NoDistroFix: r.noDistroFix, NVD: r.nvd, Found: []pageFound{}, Kinds: []string{}, Findings: []pageFinding{},
		}
		found := map[string]map[string]bool{}
		idSet := map[string]bool{}
		var due time.Time
		for _, i := range r.members {
			f := list[i]
			pf := pageFinding{
				Location: f.Location, Package: f.Package, ID: f.ID, Paths: f.Paths, Status: fixText(f), Matchers: f.Matchers,
				Data: f.Data, Reachability: f.Reachability, KEV: f.KEV, EPSS: f.EPSS, Exposure: p.Policy.ExposureOf(f.Location),
			}
			first := p.FirstSeen[f.Key()]
			if !first.IsZero() {
				pf.FirstSeen = first.UTC().Format(time.DateOnly)
			}
			if days := p.Policy.Deadlines[f.Severity]; days > 0 && isOpen(f) && !first.IsZero() {
				fd := first.UTC().Truncate(24*time.Hour).AddDate(0, 0, days)
				pf.Due = fd.Format(time.DateOnly)
				if due.IsZero() || fd.Before(due) {
					due = fd
				}
			}
			pr.Findings = append(pr.Findings, pf)
			pr.EPSS = max(pr.EPSS, f.EPSS)
			if f.Severity == r.severity && pr.SeverityFrom == "" {
				pr.SeverityFrom = f.SeverityFrom
			}
			if isOpen(f) {
				pr.Reach = findings.Strongest(pr.Reach, f.Reachability)
			}
			if !f.FixDate.IsZero() && f.FixState == findings.FixAvailable {
				if fd := f.FixDate.UTC().Format(time.DateOnly); pr.FixDate == "" || fd < pr.FixDate {
					pr.FixDate = fd
				}
			}
			if r.describes(f) {
				kind := foundKind(f, p.Kinds)
				if found[kind] == nil {
					found[kind] = map[string]bool{}
				}
				for _, l := range locate(f) {
					found[kind][l] = true
				}
			}
			for _, id := range ids(f) {
				idSet[id] = true
			}
		}
		// The details of the row's own id first, so that a row of several
		// vulnerabilities does not mix their descriptions and scores.
		for _, own := range []bool{true, false} {
			for _, i := range r.members {
				if (list[i].ID == r.id || slices.Contains(list[i].Aliases, r.id)) == own {
					pr.Details.fill(list[i])
				}
			}
		}
		if !due.IsZero() {
			pr.Due = due.Format(time.DateOnly)
			pr.DueDays = int(due.Sub(today).Hours() / 24)
			pr.Overdue = due.Before(today)
		}
		pr.State, pr.Fixable = r.state(), r.fixable
		pr.FixRoute, pr.FixTo = rowFix(r, list)
		if pl.change[i] >= 0 {
			pr.Plan = &pl.change[i]
		}
		if pl.wait[i] >= 0 {
			pr.NoFix = &pl.wait[i]
		}
		switch {
		case pr.State == stateNotAffected && r.rejected:
			// A rejected CVE is no vulnerability: nothing to fix.
			pr.Status = "CVE rejected"
		case pr.State == stateNotUsed:
			pr.Status = "not used: " + r.unused
		case pr.State == stateOpen && pr.Overdue:
			d.Counts.Overdue++
		}
		for _, k := range foundKinds {
			if set, ok := found[k]; ok {
				pr.Kinds = append(pr.Kinds, k)
				if len(set) > 0 {
					pr.Found = append(pr.Found, pageFound{Kind: k, Where: keys(set)})
				}
			}
		}
		pr.Affected = affectedOf(pr)
		pr.IDs = append([]string{r.id}, without(keys(idSet), r.id)...)
		pr.Locations = r.inventories
		for _, id := range pr.IDs {
			link(id)
		}
		link(r.advisory)
		d.Rows = append(d.Rows, pr)
	}
	d.Locations = locationCounts(list, d.Rows, p.Kinds)
	for i := range d.Locations {
		d.Locations[i].Exposure = p.Policy.ExposureOf(d.Locations[i].Name)
	}
	d.Roots = SortRoots(h.Roots)
	d.Files = h.Files
	d.Packages = packagesOf(h.Packages, d.Rows)
	return d
}

// pageChange is one change of the fix plan. Its vulnerabilities are the rows
// that name it, so the page can count them under its filters.
type pageChange struct {
	Title     string `json:"title"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package,omitempty"` // "" for a rebuild
	To        string `json:"to,omitempty"`
	Step      string `json:"step"`
	RPM       string `json:"rpm,omitempty"` // the third-party RPM it is built into
	// NeededBy names the packages that need it, and HeldBy says which of them
	// do not allow the version it moves to.
	NeededBy []string `json:"needed_by,omitempty"`
	HeldBy   []string `json:"held_by,omitempty"`
}

// pageNoFix is one package version with no fix the product can take yet.
type pageNoFix struct {
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Packages  []string `json:"packages,omitempty"`
	Ecosystem string   `json:"ecosystem"`
	WaitsFor  string   `json:"waits_for"`
}

// pagePackages lists every package a scan read for the Packages section,
// once per package version, with the places and files it was read from.
// Places and files are named once and referred to by index: 24 images ship
// 4,657 packages but only 868 package versions.
type pagePackages struct {
	Places []string      `json:"places"`
	Files  []string      `json:"files"`
	Rows   []pagePackage `json:"rows"`
}

type pagePackage struct {
	Ecosystem string   `json:"e"`
	Name      string   `json:"n"`
	Version   string   `json:"v"`
	At        [][2]int `json:"at"`             // [place, file] indexes; file -1 when none is recorded
	RPM       string   `json:"rpm,omitempty"`  // the RPM that installed it, in any place
	Dev       bool     `json:"dev,omitempty"`  // used only for tests, development or the build, in every place
	Open      int      `json:"open,omitempty"` // its open vulnerabilities: rows of the table that name this version
}

// packagesOf groups pkgs by package version for the page, and counts the
// open rows of rows that name each.
func packagesOf(pkgs []Installed, rows []pageRow) *pagePackages {
	if len(pkgs) == 0 {
		return nil
	}
	type key struct{ eco, name, version string }
	open := map[key]int{}
	for _, r := range rows {
		if r.State != "open" {
			continue
		}
		for _, name := range append([]string{r.Package}, r.Packages...) {
			open[key{r.Ecosystem, name, r.Version}]++
		}
	}
	out := &pagePackages{Places: []string{}, Files: []string{}, Rows: []pagePackage{}}
	places, files := map[string]int{}, map[string]int{}
	index := func(m map[string]int, list *[]string, s string) int {
		i, ok := m[s]
		if !ok {
			i = len(*list)
			m[s] = i
			*list = append(*list, s)
		}
		return i
	}
	byKey := map[key]int{}
	dev := map[key]bool{}
	for _, p := range pkgs {
		k := key{p.Ecosystem, p.Name, displayVersion(p.Version)}
		i, ok := byKey[k]
		if !ok {
			i = len(out.Rows)
			byKey[k] = i
			out.Rows = append(out.Rows, pagePackage{Ecosystem: k.eco, Name: k.name, Version: k.version, At: [][2]int{}, Open: open[k]})
			dev[k] = true
		}
		row := &out.Rows[i]
		if row.RPM == "" {
			row.RPM = p.RPM
		}
		dev[k] = dev[k] && p.Dev
		place := index(places, &out.Places, p.Location)
		if len(p.Files) == 0 {
			row.At = append(row.At, [2]int{place, -1})
		}
		for _, f := range p.Files {
			at := [2]int{place, index(files, &out.Files, f)}
			if !slices.Contains(row.At, at) {
				row.At = append(row.At, at)
			}
		}
	}
	for k, i := range byKey {
		out.Rows[i].Dev = dev[k]
	}
	slices.SortFunc(out.Rows, func(a, b pagePackage) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Version, b.Version))
	})
	return out
}

// fill takes the details of one of the row's findings where the row has none.
func (d *pageDetails) fill(f findings.Finding) {
	x := f.Details
	if d.Description == "" {
		d.Description = x.Description
	}
	if d.CVSS == "" && x.CVSS != "" {
		v := findings.ParseCVSS(x.CVSS)
		d.CVSS, d.CVSSScore, d.CVSSSource = x.CVSS, x.CVSSScore, x.CVSSSource
		d.Access, d.Conditions, d.CIA = v.Access(), v.Conditions(), v.Levels()
	}
	if len(d.CWEs) == 0 {
		for _, c := range x.CWEs {
			if strings.HasPrefix(c, "NVD-CWE-") { // NVD's "no information" and "other"
				continue
			}
			if name := cweName(c); name != "" {
				c += " " + name
			}
			d.CWEs = append(d.CWEs, c)
		}
	}
	d.Percentile = max(d.Percentile, x.EPSSPercentile)
	if d.KEVAdded == "" && !x.KEVAdded.IsZero() {
		d.KEVAdded = x.KEVAdded.UTC().Format(time.DateOnly)
	}
	if d.KEVDue == "" && !x.KEVDue.IsZero() {
		d.KEVDue = x.KEVDue.UTC().Format(time.DateOnly)
	}
	d.Ransomware = d.Ransomware || x.Ransomware
	if d.Status == "" {
		d.Status = x.Status
	}
}

func ids(f findings.Finding) []string { return append([]string{f.ID}, f.Aliases...) }

func without(list []string, drop string) []string {
	out := list[:0:0]
	for _, s := range list {
		if s != drop {
			out = append(out, s)
		}
	}
	return out
}

// locationCounts counts the open rows of each inventory, as the table shows
// them when filtered to it, the most severe first; inventories without open
// rows come last.
func locationCounts(list []findings.Finding, rows []pageRow, kinds map[string]string) []pageLocation {
	byName := map[string]*pageLocation{}
	for _, f := range list {
		if byName[f.Location] != nil {
			continue
		}
		byName[f.Location] = &pageLocation{Name: f.Location, Kind: foundKind(f, kinds), BySeverity: map[string]int{}}
	}
	for _, r := range rows {
		if r.State != stateOpen {
			continue
		}
		for _, name := range r.Locations {
			l := byName[name]
			l.Open++
			if r.Fixable {
				l.Fixable++
			}
			l.BySeverity[r.Severity]++
			if r.KEV {
				l.KEV++
			}
		}
	}
	out := make([]pageLocation, 0, len(byName))
	for _, l := range byName {
		out = append(out, *l)
	}
	sortLocations(out)
	return out
}

// sortLocations labels each location so that no two read the same, and
// orders them the most severe first, then by label and name: the order is
// the same on every run.
func sortLocations(ls []pageLocation) {
	names := make([]string, len(ls))
	for i, l := range ls {
		names[i] = l.Name
	}
	label := labels(names)
	for i := range ls {
		ls[i].Label = label[ls[i].Name]
		if ls[i].Name == "source" {
			ls[i].Label = "repository files"
		}
	}
	rank := func(l pageLocation) []int {
		return []int{l.KEV, l.BySeverity["critical"], l.BySeverity["high"], l.BySeverity["medium"], l.Open}
	}
	sort.SliceStable(ls, func(i, j int) bool {
		a, b := rank(ls[i]), rank(ls[j])
		for k := range a {
			if a[k] != b[k] {
				return a[k] > b[k]
			}
		}
		if ls[i].Label != ls[j].Label {
			return ls[i].Label < ls[j].Label
		}
		return ls[i].Name < ls[j].Name
	})
}

// affectedOf says how strongly the product is affected by a row, from the
// strongest evidence there is. Open rows: "called" when govulncheck traced a
// call from the source to the vulnerable function, "linked" when a binary
// contains it, and "unknown" when nothing checked the code and only the
// version is in the vulnerable range, which is all there is for any package
// but Go. Other rows:
// "not-shipped", "not-used" for a package on a host that nothing uses,
// "rejected" for a withdrawn CVE, and "unused" when govulncheck found the
// vulnerable code neither linked nor called.
func affectedOf(r pageRow) string {
	switch {
	case r.State == "not-shipped", r.State == "not-used":
		return r.State
	case r.State == "not-affected" && r.Details.Status == findings.StatusRejected:
		return "rejected"
	case r.State == "not-affected":
		return "unused"
	case r.Reach == findings.ReachCalled:
		return "called"
	case r.Reach == findings.ReachPresent:
		return "linked"
	}
	return "unknown"
}

// foundKinds are the kinds of scan a finding can come from, in the order the
// page shows them.
var foundKinds = []string{"repo", "image", "file", "host"}

// foundKind says what kind of scan found f: "repo" for the lockfiles and
// go.mod files of a repository, "image" for a container image, "file" for
// one file or SBOM, and "host" for the running system. A saved finding names it in its inventory id; for
// one not saved, the scan reports it in kinds.
func foundKind(f findings.Finding, kinds map[string]string) string {
	kind := kinds[f.Location]
	if kind == "" {
		kind, _, _ = strings.Cut(f.Inventory, ":")
	}
	switch {
	case f.Location == "source" || kind == inventory.KindSource:
		return "repo"
	case kind == inventory.KindArtifact:
		return "file"
	case kind == inventory.KindHost:
		return "host"
	}
	return "image"
}
