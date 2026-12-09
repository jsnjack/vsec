package report

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/jsnjack/secscan/internal/findings"
)

// Page holds what the HTML report shows beside the findings.
type Page struct {
	Generated time.Time
	Version   string               // secscan's version, for the footer
	FirstSeen map[string]time.Time // Finding.Key → first seen in the findings history
	Policy    findings.Policy      // priority settings: EPSS threshold, deadlines, exposure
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
	Files     []File            `json:"files,omitempty"`
	URLs      map[string]string `json:"urls"`
	Policy    pagePolicy        `json:"policy"`
}

// pagePolicy shows the priority settings in force, so a reader can tell why
// a finding got its priority.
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
	NotPresent int            `json:"not_present"`
	Locations  int            `json:"locations"`
	ByPriority map[string]int `json:"by_priority"` // open findings by priority key
	Overdue    int            `json:"overdue"`     // open findings past their deadline
}

// pageRow is a row of the terminal table, with the findings it stands for.
type pageRow struct {
	Severity  string        `json:"severity"`
	Package   string        `json:"package"`
	Version   string        `json:"version"`
	Ecosystem string        `json:"ecosystem"`
	ID        string        `json:"id"`
	IDs       []string      `json:"ids"` // every id of its findings, ID first
	Status    string        `json:"status"`
	State     string        `json:"state"` // open, not-shipped or not-affected
	Fixable   bool          `json:"fixable,omitempty"`
	FixRoute  string        `json:"fix_route,omitempty"` // rebuild, patch, minor, major or upgrade
	FixDate   string        `json:"fix_date,omitempty"`  // when the fix was released
	KEV       bool          `json:"kev,omitempty"`
	EPSS      float64       `json:"epss,omitempty"`
	Advisory  string        `json:"advisory,omitempty"`
	NVD       bool          `json:"nvd,omitempty"`
	Priority  string        `json:"priority"` // act-now, next-release, track or not-affected
	Reasons   []string      `json:"reasons,omitempty"`
	Due       string        `json:"due,omitempty"`      // the earliest deadline of its open findings
	DueDays   int           `json:"due_days,omitempty"` // days left until Due; negative when overdue
	Overdue   bool          `json:"overdue,omitempty"`
	Details   pageDetails   `json:"details"`
	Found     []string      `json:"found"`     // files of a source scan, or images
	Locations []string      `json:"locations"` // inventories: "source" or an image
	Findings  []pageFinding `json:"findings"`
}

// pageDetails describe the row's vulnerability, for its expanded view.
type pageDetails struct {
	Description string   `json:"description,omitempty"`
	CVSS        string   `json:"cvss,omitempty"`
	CVSSScore   float64  `json:"cvss_score,omitempty"`
	CVSSSource  string   `json:"cvss_source,omitempty"`
	Attack      string   `json:"attack,omitempty"` // who can attack, from the CVSS vector
	Impact      string   `json:"impact,omitempty"` // what an attack could do
	CWEs        []string `json:"cwes,omitempty"`   // "CWE-400 Uncontrolled resource consumption"
	Percentile  float64  `json:"epss_percentile,omitempty"`
	KEVAdded    string   `json:"kev_added,omitempty"`
	KEVDue      string   `json:"kev_due,omitempty"`
	Ransomware  bool     `json:"ransomware,omitempty"`
	Status      string   `json:"status,omitempty"` // rejected, disputed or analyzing
}

type pageFinding struct {
	Location     string   `json:"location"`
	ID           string   `json:"id"`
	Paths        []string `json:"paths,omitempty"`
	Status       string   `json:"status"`
	Matchers     []string `json:"matchers,omitempty"`
	Data         string   `json:"data,omitempty"`
	Reachability string   `json:"reachability,omitempty"`
	KEV          bool     `json:"kev,omitempty"`
	EPSS         float64  `json:"epss,omitempty"`
	FirstSeen    string   `json:"first_seen,omitempty"`
	Priority     string   `json:"priority"`
	Exposure     string   `json:"exposure,omitempty"`
	Due          string   `json:"due,omitempty"`
}

// pageLocation counts one inventory's open findings by severity.
type pageLocation struct {
	Name       string         `json:"name"`
	Label      string         `json:"label"`
	Open       int            `json:"open"`
	BySeverity map[string]int `json:"by_severity"`
	KEV        int            `json:"kev,omitempty"`
	Exposure   string         `json:"exposure,omitempty"`
}

func severityKey(s findings.Severity) string { return strings.ToLower(s.String()) }

func pageDataOf(h Header, list []findings.Finding, p Page) pageData {
	c := Count(list)
	d := pageData{
		Title:     h.Title,
		Details:   h.Details,
		Notes:     h.Notes,
		Unit:      h.Unit,
		Generated: p.Generated.UTC().Format("2006-01-02 15:04 UTC"),
		Version:   p.Version,
		Counts: pageCounts{
			Open: c.Open, KEV: c.KEV, Fixable: c.Fixable, NotShipped: c.NotShipped,
			NotPresent: c.NotPresent, Locations: c.Locations, BySeverity: map[string]int{}, ByPriority: map[string]int{},
		},
		Rows:      []pageRow{},
		Locations: []pageLocation{},
		URLs:      map[string]string{},
		Policy:    pagePolicy{EPSS: p.Policy.EPSS, Exposure: p.Policy.Exposure},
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
	for _, r := range rows(list) {
		pr := pageRow{
			Severity: severityKey(r.severity), Package: r.pkg, Version: displayVersion(r.version),
			Ecosystem: r.ecosystem, ID: r.id, Status: r.fix, State: "open", KEV: r.kev,
			Advisory: r.advisory, NVD: r.nvd, Found: r.locations, Findings: []pageFinding{},
		}
		idSet, locations := map[string]bool{}, map[string]bool{}
		shipped := false
		var best findings.Assessment
		var due time.Time
		bestSet := false
		for _, i := range r.members {
			f := list[i]
			a := p.Policy.Assess(f)
			pf := pageFinding{
				Location: f.Location, ID: f.ID, Paths: f.Paths, Status: fixText(f), Matchers: f.Matchers,
				Data: f.Data, Reachability: f.Reachability, KEV: f.KEV, EPSS: f.EPSS,
				Priority: a.Priority.Key(), Exposure: a.Exposure,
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
			if !bestSet || a.Priority > best.Priority {
				best, bestSet = a, true
			}
			if f.Open() {
				d.Counts.ByPriority[a.Priority.Key()]++
				if pf.Due != "" && pf.Due < today.Format(time.DateOnly) {
					d.Counts.Overdue++
				}
			}
			pr.Findings = append(pr.Findings, pf)
			pr.EPSS = max(pr.EPSS, f.EPSS)
			pr.Fixable = pr.Fixable || (f.Open() && f.FixState == findings.FixAvailable && releasedFix(f) != "")
			if route := fixRoute(f); route != "" && (pr.FixRoute == "" || routeRank[route] < routeRank[pr.FixRoute]) {
				pr.FixRoute = route
			}
			if !f.FixDate.IsZero() && f.FixState == findings.FixAvailable {
				if fd := f.FixDate.UTC().Format(time.DateOnly); pr.FixDate == "" || fd < pr.FixDate {
					pr.FixDate = fd
				}
			}
			pr.Details.fill(f)
			shipped = shipped || f.Shipped
			locations[f.Location] = true
			for _, id := range ids(f) {
				idSet[id] = true
			}
		}
		pr.Priority, pr.Reasons = best.Priority.Key(), best.Reasons
		if !due.IsZero() {
			pr.Due = due.Format(time.DateOnly)
			pr.DueDays = int(due.Sub(today).Hours() / 24)
			pr.Overdue = due.Before(today)
		}
		switch {
		case r.open:
		case !shipped:
			pr.State = "not-shipped"
		default:
			pr.State = "not-affected"
		}
		pr.IDs = append([]string{r.id}, without(keys(idSet), r.id)...)
		pr.Locations = keys(locations)
		for _, id := range pr.IDs {
			link(id)
		}
		link(r.advisory)
		d.Rows = append(d.Rows, pr)
	}
	d.Locations = locationCounts(list)
	for i := range d.Locations {
		d.Locations[i].Exposure = p.Policy.ExposureOf(d.Locations[i].Name)
	}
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
		d.Attack, d.Impact = v.Attack(), v.Impact()
	}
	if len(d.CWEs) == 0 {
		for _, c := range x.CWEs {
			if strings.HasPrefix(c, "NVD-CWE-") { // NVD's "no information" and "other"
				continue
			}
			if name := cweNames[c]; name != "" {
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
func locationCounts(list []findings.Finding) []pageLocation {
	byName := map[string]*pageLocation{}
	for _, f := range list {
		l := byName[f.Location]
		if l == nil {
			label := shortRef(f.Location)
			if f.Location == "source" {
				label = "source files"
			}
			l = &pageLocation{Name: f.Location, Label: label, BySeverity: map[string]int{}}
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
