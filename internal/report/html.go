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
}

type pageCounts struct {
	Open       int            `json:"open"`
	BySeverity map[string]int `json:"by_severity"`
	KEV        int            `json:"kev"`
	Fixable    int            `json:"fixable"`
	NotShipped int            `json:"not_shipped"`
	NotPresent int            `json:"not_present"`
	Locations  int            `json:"locations"`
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
	KEV       bool          `json:"kev,omitempty"`
	EPSS      float64       `json:"epss,omitempty"`
	Advisory  string        `json:"advisory,omitempty"`
	NVD       bool          `json:"nvd,omitempty"`
	Found     []string      `json:"found"`     // files of a source scan, or images
	Locations []string      `json:"locations"` // inventories: "source" or an image
	Findings  []pageFinding `json:"findings"`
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
}

// pageLocation counts one inventory's open findings by severity.
type pageLocation struct {
	Name       string         `json:"name"`
	Label      string         `json:"label"`
	Open       int            `json:"open"`
	BySeverity map[string]int `json:"by_severity"`
	KEV        int            `json:"kev,omitempty"`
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
			NotPresent: c.NotPresent, Locations: c.Locations, BySeverity: map[string]int{},
		},
		Rows:      []pageRow{},
		Locations: []pageLocation{},
		URLs:      map[string]string{},
	}
	for s, n := range c.BySeverity {
		d.Counts.BySeverity[severityKey(s)] = n
	}
	link := func(id string) {
		if u := URL(id); u != "" {
			d.URLs[id] = u
		}
	}
	for _, r := range rows(list) {
		pr := pageRow{
			Severity: severityKey(r.severity), Package: r.pkg, Version: displayVersion(r.version),
			Ecosystem: r.ecosystem, ID: r.id, Status: r.fix, State: "open", KEV: r.kev,
			Advisory: r.advisory, NVD: r.nvd, Found: r.locations, Findings: []pageFinding{},
		}
		idSet, locations := map[string]bool{}, map[string]bool{}
		shipped := false
		for _, i := range r.members {
			f := list[i]
			pf := pageFinding{
				Location: f.Location, ID: f.ID, Paths: f.Paths, Status: fixText(f), Matchers: f.Matchers,
				Data: f.Data, Reachability: f.Reachability, KEV: f.KEV, EPSS: f.EPSS,
			}
			if t, ok := p.FirstSeen[f.Key()]; ok && !t.IsZero() {
				pf.FirstSeen = t.UTC().Format(time.DateOnly)
			}
			pr.Findings = append(pr.Findings, pf)
			pr.EPSS = max(pr.EPSS, f.EPSS)
			pr.Fixable = pr.Fixable || (f.Open() && f.FixState == findings.FixAvailable && releasedFix(f) != "")
			shipped = shipped || f.Shipped
			locations[f.Location] = true
			for _, id := range ids(f) {
				idSet[id] = true
			}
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
	d.Files = h.Files
	return d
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
