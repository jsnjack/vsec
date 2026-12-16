package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/findings"
)

// pageLookup lets the page answer a search for a vulnerability that no row
// shows: the package versions its records name in the places scanned, and
// why none of them is a finding. It holds every vulnerability the data names
// for a package the scan found, at any version.
type pageLookup struct {
	Data   string     `json:"data"`   // when the vulnerability data was taken
	Places []string   `json:"places"` // every place scanned; entries name them by index
	Vulns  []pageVuln `json:"vulns"`
	// ThirdParty qualifies an answer that a vulnerability affects none of
	// the places, as vsec explain does; Unsure is set when it is a warning.
	ThirdParty string `json:"third_party,omitempty"`
	Unsure     bool   `json:"unsure,omitempty"`
}

// pageVuln is one vulnerability: its ids and the package versions its
// records name, grouped as vsec explain prints them.
type pageVuln struct {
	IDs     []string       `json:"ids"`
	Entries []pageEvidence `json:"entries"`
	// What the vulnerability is, whoever it affects: its severity and who
	// rated it, its details, and the page that explains it.
	Severity     string      `json:"severity,omitempty"`
	SeverityFrom string      `json:"severity_from,omitempty"`
	Details      pageDetails `json:"details"`
	URL          string      `json:"url,omitempty"`
}

type pageEvidence struct {
	Verdict  string   `json:"verdict"` // fixed or set aside
	Packages []string `json:"packages"`
	Version  string   `json:"version"`
	Lines    []string `json:"lines"`
	Places   []int    `json:"places"`
}

// packedLookup gives the page's answers for a search, as gzip-compressed
// JSON in base64, or "" without the evidence. Compressed, the answers of
// two dozen images take a tenth of their 500 KB, and the page unpacks them
// only for a search.
func packedLookup(p Page, list []findings.Finding, unit string) (string, error) {
	l := lookupOf(p, list, unit)
	if l == nil {
		return "", nil
	}
	if err := l.describe(p.Describe); err != nil {
		return "", err
	}
	data, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("encode the page's lookup: %w", err)
	}
	var b bytes.Buffer
	z, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return "", fmt.Errorf("compress the page's lookup: %w", err)
	}
	if _, err := z.Write(data); err != nil {
		return "", fmt.Errorf("compress the page's lookup: %w", err)
	}
	if err := z.Close(); err != nil {
		return "", fmt.Errorf("compress the page's lookup: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes()), nil
}

// lookupOf gives the page's answers for the vulnerabilities whose records a
// scan kept (scan.KeepAll) and that no finding of list shows.
func lookupOf(p Page, list []findings.Finding, unit string) *pageLookup {
	if p.Records == nil && p.SetAside == nil {
		return nil
	}
	l := &pageLookup{Places: slices.Sorted(maps.Keys(p.Kinds)), Vulns: []pageVuln{}}
	l.ThirdParty, l.Unsure = thirdPartyNote(cleanThirdParty(p.ThirdParty), unit)
	if !p.Data.IsZero() {
		l.Data = p.Data.UTC().Format("2006-01-02 15:04 UTC")
	}
	index := map[string]int{}
	for i, place := range l.Places {
		index[place] = i
	}
	groups := groupVulns(p.Records, p.SetAside)
	shown := map[*vulnGroup]bool{}
	for _, f := range list {
		for _, id := range findings.Identifiers(f) {
			if g := groups.of[id]; g != nil {
				shown[g] = true
			}
		}
	}
	all := func([]string) bool { return true }
	for _, g := range groups.list {
		if shown[g] {
			continue
		}
		answers, _ := Explain(all, nil, nil, g.records, g.aside)
		v := pageVuln{IDs: g.ids}
		for _, a := range groupAnswers(answers) {
			e := pageEvidence{Verdict: a.verdict, Packages: a.packages, Version: a.version, Lines: a.lines, Places: []int{}}
			for _, place := range a.places {
				if i, ok := index[place]; ok {
					e.Places = append(e.Places, i)
				}
			}
			v.Entries = append(v.Entries, e)
		}
		l.Vulns = append(l.Vulns, v)
	}
	return l
}

// describe fills in what each vulnerability is, from what fill gives for its
// ids. The descriptions of those whose versions all lie outside the affected
// range are left to the page it links: for 2,200 of 2,450 vulnerabilities of 24
// images they would add 300 KB that answer nothing.
func (l *pageLookup) describe(fill func([]findings.Finding) error) error {
	if fill == nil {
		return nil
	}
	fs := make([]findings.Finding, len(l.Vulns))
	for i, v := range l.Vulns {
		// The CVE is the id that records describe, whatever its place.
		primary := max(0, slices.IndexFunc(v.IDs, isCVE))
		fs[i] = findings.Finding{ID: v.IDs[primary], Aliases: without(v.IDs, v.IDs[primary])}
	}
	if err := fill(fs); err != nil {
		return fmt.Errorf("describe the page's lookup: %w", err)
	}
	for i, f := range fs {
		v := &l.Vulns[i]
		v.Severity, v.SeverityFrom, v.URL = severityKey(f.Severity), f.SeverityFrom, pageURL(f.ID, f.Details)
		v.Details.fill(f)
		v.Details.CVSS, v.Details.CWEs = "", nil // the answer shows the vector in words
		if !slices.ContainsFunc(v.Entries, func(e pageEvidence) bool { return e.Verdict != VerdictFixed }) {
			v.Details.Description = ""
		}
	}
	return nil
}

// vulnGroup is one vulnerability: its ids and the evidence that names any.
type vulnGroup struct {
	ids     []string
	records []findings.Record
	aside   []findings.SetAside
}

type vulnGroups struct {
	list []*vulnGroup
	of   map[string]*vulnGroup // id → its vulnerability
}

// groupVulns groups records and matches set aside by vulnerability: ids
// joined by aliases, as vsec explain follows them. A record or match whose
// ids name more than one CVE, such as a distribution's advisory that fixes
// several vulnerabilities, joins none: it belongs to the vulnerability of
// each CVE it names.
func groupVulns(records []findings.Record, aside []findings.SetAside) vulnGroups {
	parent := map[string]string{}
	var find func(string) string
	find = func(id string) string {
		p, ok := parent[id]
		if !ok {
			parent[id] = id
			return id
		}
		if p == id {
			return id
		}
		root := find(p)
		parent[id] = root
		return root
	}
	join := func(ids []string) {
		if findings.CVECount(ids) > 1 {
			for _, id := range ids {
				if isCVE(id) {
					find(id)
				}
			}
			return
		}
		root := find(ids[0])
		for _, id := range ids[1:] {
			if r := find(id); r != root {
				parent[r] = root
			}
		}
	}
	recordIDs := func(r findings.Record) []string { return append([]string{r.ID}, r.Aliases...) }
	for _, r := range records {
		join(recordIDs(r))
	}
	for _, a := range aside {
		join(findings.Identifiers(a.Finding))
	}
	g := vulnGroups{of: map[string]*vulnGroup{}}
	byRoot := map[string]*vulnGroup{}
	for _, id := range slices.Sorted(maps.Keys(parent)) {
		root := find(id)
		v := byRoot[root]
		if v == nil {
			v = &vulnGroup{}
			byRoot[root] = v
			g.list = append(g.list, v)
		}
		// A link such as golang/vulndb#2 joins ids but is none.
		if !strings.Contains(id, "/") {
			v.ids = append(v.ids, id)
		}
		g.of[id] = v
	}
	// members gives the vulnerabilities evidence with these ids belongs to.
	members := func(ids []string) []*vulnGroup {
		var out []*vulnGroup
		for _, id := range ids {
			if findings.CVECount(ids) > 1 && !isCVE(id) {
				continue
			}
			if v := g.of[id]; v != nil && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	for _, r := range records {
		for _, v := range members(recordIDs(r)) {
			v.records = append(v.records, r)
		}
	}
	for _, a := range aside {
		for _, v := range members(findings.Identifiers(a.Finding)) {
			v.aside = append(v.aside, a)
		}
	}
	return g
}

func isCVE(id string) bool { return findings.CVECount([]string{id}) == 1 }
