package report

import (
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
	data, err := json.Marshal(pageDataOf(h, list, p))
	if err != nil {
		return fmt.Errorf("encode report data: %w", err)
	}
	err = pageTemplate.Execute(w, struct {
		Title string
		CSS   template.CSS
		JS    template.JS
		Data  template.JS
	}{
		Title: h.Title,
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
	URLs      map[string]string `json:"urls"`
	Policy    pagePolicy        `json:"policy"`
	// Ecosystems are the ecosystems the page opens with, from --ecosystem.
	Ecosystems []string `json:"ecosystems,omitempty"`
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
	Rejected   int            `json:"rejected"` // open findings whose CVE was rejected
	Locations  int            `json:"locations"`
	Overdue    int            `json:"overdue"` // open findings past their deadline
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
	Reach        string        `json:"reach,omitempty"`     // govulncheck's strongest reachability of its open findings
	Affected     string        `json:"affected"`            // how strongly the product is affected: see affectedOf
	FixDate      string        `json:"fix_date,omitempty"`  // when the fix was released
	KEV          bool          `json:"kev,omitempty"`
	EPSS         float64       `json:"epss,omitempty"`
	Advisory     string        `json:"advisory,omitempty"`
	NVD          bool          `json:"nvd,omitempty"`
	Due          string        `json:"due,omitempty"`      // the earliest deadline of its open findings
	DueDays      int           `json:"due_days,omitempty"` // days left until Due; negative when overdue
	Overdue      bool          `json:"overdue,omitempty"`
	Details      pageDetails   `json:"details"`
	Found        []pageFound   `json:"found"`     // where, by kind: repository files, images, other files
	Kinds        []string      `json:"kinds"`     // the kinds of scan that found it: repo, image, file
	Locations    []string      `json:"locations"` // inventories: "source" or an image
	Findings     []pageFinding `json:"findings"`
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

// pageLocation counts one inventory's open findings by severity.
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
	BySeverity map[string]int `json:"by_severity"`
	KEV        int            `json:"kev,omitempty"`
	Exposure   string         `json:"exposure,omitempty"`
}

func severityKey(s findings.Severity) string { return strings.ToLower(s.String()) }

func pageDataOf(h Header, list []findings.Finding, p Page) pageData {
	// The page shows an open finding whose CVE was rejected as not affected,
	// so its counts leave it out of the open ones.
	rejected := func(f findings.Finding) bool { return f.Open() && f.Details.Status == findings.StatusRejected }
	c := Count(slices.DeleteFunc(slices.Clone(list), rejected))
	d := pageData{
		Title:     h.Title,
		Details:   h.Details,
		Notes:     h.Notes,
		Unit:      h.Unit,
		Generated: p.Generated.UTC().Format("2006-01-02 15:04 UTC"),
		Version:   p.Version,
		Counts: pageCounts{
			Open: c.Open, KEV: c.KEV, Fixable: c.Fixable, NotShipped: c.NotShipped, NotUsed: c.NotUsed,
			NotPresent: c.NotPresent, Rejected: len(list) - c.Open - c.NotShipped - c.NotUsed - c.NotPresent, Locations: c.Locations, BySeverity: map[string]int{},
		},
		Rows:       []pageRow{},
		Locations:  []pageLocation{},
		URLs:       map[string]string{},
		Policy:     pagePolicy{EPSS: p.Policy.EPSS, Exposure: p.Policy.Exposure},
		Ecosystems: h.Ecosystems,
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
	for _, r := range groupRows(list, grouping{source: true}) {
		pr := pageRow{
			Severity: severityKey(r.severity), Package: r.pkg, Version: displayVersion(r.version),
			Ecosystem: r.ecosystem, Packages: r.pkgs, ID: r.id, Status: r.fix, State: "open", KEV: r.kev,
			Advisory: r.advisory, NVD: r.nvd, Found: []pageFound{}, Kinds: []string{}, Findings: []pageFinding{},
		}
		found := map[string]map[string]bool{}
		idSet, locations := map[string]bool{}, map[string]bool{}
		shipped, used := false, false
		unused := "" // why a finding of it is on a host but not used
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
			if days := p.Policy.Deadlines[f.Severity]; days > 0 && f.Open() && !first.IsZero() {
				fd := first.UTC().Truncate(24*time.Hour).AddDate(0, 0, days)
				pf.Due = fd.Format(time.DateOnly)
				if due.IsZero() || fd.Before(due) {
					due = fd
				}
			}
			if f.Open() && pf.Due != "" && pf.Due < today.Format(time.DateOnly) {
				d.Counts.Overdue++
			}
			pr.Findings = append(pr.Findings, pf)
			pr.EPSS = max(pr.EPSS, f.EPSS)
			if f.Severity == r.severity && pr.SeverityFrom == "" {
				pr.SeverityFrom = f.SeverityFrom
			}
			pr.Fixable = pr.Fixable || (f.Open() && f.FixState == findings.FixAvailable && releasedFix(f) != "")
			if route := fixRoute(f); route != "" && (pr.FixRoute == "" || routeRank[route] < routeRank[pr.FixRoute]) {
				pr.FixRoute, pr.FixTo = route, fixTarget(f, route)
			}
			if f.Open() {
				pr.Reach = findings.Strongest(pr.Reach, f.Reachability)
			}
			if !f.FixDate.IsZero() && f.FixState == findings.FixAvailable {
				if fd := f.FixDate.UTC().Format(time.DateOnly); pr.FixDate == "" || fd < pr.FixDate {
					pr.FixDate = fd
				}
			}
			shipped = shipped || f.Shipped
			if f.Unused == "" {
				used = true
			} else if unused == "" {
				unused = f.Unused
			}
			locations[f.Location] = true
			kind := foundKind(f, p.Kinds)
			if found[kind] == nil {
				found[kind] = map[string]bool{}
			}
			for _, l := range locate(f) {
				found[kind][l] = true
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
		switch {
		case r.open && pr.Details.Status == findings.StatusRejected:
			// A rejected CVE is no vulnerability: nothing to fix.
			pr.State, pr.Status = "not-affected", "CVE rejected"
		case r.open:
		case !shipped:
			pr.State = "not-shipped"
		case !used:
			pr.State, pr.Status = "not-used", "not used: "+unused
		default:
			pr.State = "not-affected"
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
		pr.Locations = keys(locations)
		for _, id := range pr.IDs {
			link(id)
		}
		link(r.advisory)
		d.Rows = append(d.Rows, pr)
	}
	d.Locations = locationCounts(list, p.Kinds)
	for i := range d.Locations {
		d.Locations[i].Exposure = p.Policy.ExposureOf(d.Locations[i].Name)
	}
	d.Roots = SortRoots(h.Roots)
	d.Files = h.Files
	return d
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

// locationCounts counts the open findings of each inventory, the most
// severe first; inventories without open findings come last.
func locationCounts(list []findings.Finding, kinds map[string]string) []pageLocation {
	byName := map[string]*pageLocation{}
	for _, f := range list {
		l := byName[f.Location]
		if l == nil {
			label := shortRef(f.Location)
			if f.Location == "source" {
				label = "repository files"
			}
			l = &pageLocation{Name: f.Location, Label: label, Kind: foundKind(f, kinds), BySeverity: map[string]int{}}
			byName[f.Location] = l
		}
		if f.Open() {
			l.Open++
			l.BySeverity[severityKey(f.Severity)]++
			if f.KEV {
				l.KEV++
			}
		}
	}
	out := make([]pageLocation, 0, len(byName))
	for _, l := range byName {
		out = append(out, *l)
	}
	rank := func(l pageLocation) []int {
		return []int{l.KEV, l.BySeverity["critical"], l.BySeverity["high"], l.BySeverity["medium"], l.Open}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := rank(out[i]), rank(out[j])
		for k := range a {
			if a[k] != b[k] {
				return a[k] > b[k]
			}
		}
		return out[i].Label < out[j].Label
	})
	return out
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
