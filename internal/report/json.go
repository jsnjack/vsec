package report

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

// jsonChange is one change of the fix plan.
type jsonChange struct {
	Change    string   `json:"change"`
	Ecosystem string   `json:"ecosystem,omitempty"` // "" for a rebuild
	Package   string   `json:"package,omitempty"`   // "" for a rebuild
	Packages  []string `json:"packages,omitempty"`  // for a rebuild, what it updates
	From      []string `json:"from,omitempty"`
	To        string   `json:"to,omitempty"`
	Step      string   `json:"step"`
	RPM       string   `json:"rpm,omitempty"`
	// FoundIn are the places with the package now, and its files there.
	FoundIn []jsonPlace `json:"found_in"`
	// NeededBy are the packages that need it, those that hold it back first.
	NeededBy []jsonNeed          `json:"needed_by,omitempty"`
	Fixes    []jsonVulnerability `json:"fixes"`
}

// jsonNeed is a package that needs the one a change upgrades.
type jsonNeed struct {
	Package  string `json:"package"`
	Version  string `json:"version"`
	Requires string `json:"requires,omitempty"`
	Marker   string `json:"marker,omitempty"`
	// AllowsFix says whether Requires allows the version the change moves
	// to; left out when that is not known.
	AllowsFix *bool `json:"allows_fix,omitempty"`
}

type jsonPlace struct {
	Location string   `json:"location"`
	Files    []string `json:"files,omitempty"`
}

type jsonVulnerability struct {
	ID       string   `json:"id"`
	OtherIDs []string `json:"other_ids,omitempty"`
	Severity string   `json:"severity"`
	KEV      bool     `json:"kev,omitempty"`
	EPSS     float64  `json:"epss,omitempty"`
}

// jsonWaiting is one package version with no fix the product can take yet.
type jsonWaiting struct {
	Package         string   `json:"package"`
	Version         string   `json:"version"`
	Ecosystem       string   `json:"ecosystem"`
	WaitsFor        string   `json:"waits_for"`
	Severity        string   `json:"severity"` // the worst of its vulnerabilities
	KEV             bool     `json:"kev,omitempty"`
	Vulnerabilities []string `json:"vulnerabilities"`
}

type jsonCounts struct {
	Fixable  int `json:"fixable"`
	Changes  int `json:"changes"`
	NoFixYet int `json:"no_fix_yet"`
	Open     int `json:"open"`
}

// JSON prints the fix plan of list for scripts and coding agents: the changes
// that fix something, then the packages with no fix yet, each vulnerability
// once in its change or package. The TSV has every finding in every location, a hundred times as much
// for a release of two dozen images.
//
// Each change and package is one line, so that head, grep and tools that cut
// long files keep whole entries. It holds no advisory text, which anyone can
// write and an agent could take for instructions, and no install command:
// which one is right depends on the project's package manager.
func JSON(w io.Writer, h Header, list []findings.Finding) error {
	h, list = cleanHeader(h), cleanFindings(list)
	vs := vulnerabilities(list)
	p := planOf(vs, list)
	p.readNeeds(vs, list, needsIn(h.Packages))
	c := Count(list)
	var b bytes.Buffer
	b.WriteString("{\n")
	field := func(name string, v any) error {
		text, err := jsonText(v)
		if err != nil {
			return err
		}
		b.WriteString(`"` + name + `": ` + text + ",\n")
		return nil
	}
	if err := field("target", h.Title); err != nil {
		return err
	}
	// Without a failure the plan covers everything the command named.
	if err := field("complete", len(h.Failures) == 0); err != nil {
		return err
	}
	if !h.DataAsOf.IsZero() {
		if err := field("data_as_of", h.DataAsOf.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	if err := field("counts", jsonCounts{Fixable: c.Fixable, Changes: c.Changes, NoFixYet: c.NoFixYet, Open: c.Open}); err != nil {
		return err
	}
	if len(h.Ecosystems) > 0 {
		if err := field("ecosystems", h.Ecosystems); err != nil {
			return err
		}
		if err := field("hidden_open", h.HiddenOpen); err != nil {
			return err
		}
	}
	changes := make([]any, len(p.changes))
	for i, c := range p.changes {
		changes[i] = jsonChangeOf(c, vs, list)
	}
	waits := make([]any, len(p.waiting))
	for i, g := range p.waiting {
		worst := weigh(vs, list, g.rows)
		e := jsonWaiting{Package: g.pkg, Version: g.version, Ecosystem: g.ecosystem, WaitsFor: g.text(), Severity: severityKey(worst.worst), KEV: worst.kev > 0}
		for _, r := range g.rows {
			e.Vulnerabilities = append(e.Vulnerabilities, vs[r].id)
		}
		waits[i] = e
	}
	lists := []struct {
		name  string
		items []any
	}{{"fix", changes}, {"no_fix_yet", waits}, {"warnings", anys(h.Warnings)}, {"failures", anys(h.Failures)}}
	for i, l := range lists {
		b.WriteString(`"` + l.name + `": [`)
		for k, item := range l.items {
			text, err := jsonText(item)
			if err != nil {
				return err
			}
			if k > 0 {
				b.WriteString(",")
			}
			b.WriteString("\n" + text)
		}
		if len(l.items) > 0 {
			b.WriteString("\n")
		}
		b.WriteString("]")
		if i < len(lists)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	_, err := w.Write(b.Bytes())
	return err
}

func jsonChangeOf(c change, vs []row, list []findings.Finding) jsonChange {
	out := jsonChange{Change: c.title(), Ecosystem: c.ecosystem, Package: c.pkg, From: c.from, To: c.to, Step: c.step, RPM: c.rpm}
	if c.step == routeRebuild {
		out.Ecosystem, out.Packages = "", c.pkgs
	}
	for _, d := range c.neededBy {
		n := jsonNeed{Package: d.pkg, Version: d.version, Requires: d.requires, Marker: d.marker}
		if d.known {
			n.AllowsFix = &d.allows
		}
		out.NeededBy = append(out.NeededBy, n)
	}
	places, fixes := map[string]int{}, map[string]int{}
	for _, i := range c.rows {
		r := vs[i]
		// Two versions of a package, such as two Go releases, can have the
		// same vulnerability: the change fixes it once.
		at, ok := fixes[r.id]
		if !ok {
			at = len(out.Fixes)
			fixes[r.id] = at
			out.Fixes = append(out.Fixes, jsonVulnerability{ID: r.id, Severity: severityKey(r.severity)})
		}
		v := &out.Fixes[at]
		v.KEV = v.KEV || r.kev
		for _, m := range r.members {
			f := list[m]
			for _, id := range append([]string{f.ID}, f.Aliases...) {
				if id != r.id && !slices.Contains(v.OtherIDs, id) {
					v.OtherIDs = append(v.OtherIDs, id)
				}
			}
			v.EPSS = max(v.EPSS, f.EPSS)
			if !isOpen(f) {
				continue
			}
			k, ok := places[f.Location]
			if !ok {
				k = len(out.FoundIn)
				places[f.Location] = k
				out.FoundIn = append(out.FoundIn, jsonPlace{Location: f.Location})
			}
			// A rebuild changes no file of the product, and its packages are
			// all in the one package database.
			if c.step == routeRebuild {
				continue
			}
			for _, p := range f.Paths {
				// A Python package's METADATA stands for the files beside it.
				if dir := path.Dir(p); strings.HasSuffix(dir, ".dist-info") && path.Base(p) != "METADATA" && slices.Contains(f.Paths, path.Join(dir, "METADATA")) {
					continue
				}
				if !slices.Contains(out.FoundIn[k].Files, p) {
					out.FoundIn[k].Files = append(out.FoundIn[k].Files, p)
				}
			}
		}
	}
	for i := range out.Fixes {
		v := &out.Fixes[i]
		slices.Sort(v.OtherIDs)
		v.EPSS = math.Round(v.EPSS*1e5) / 1e5
	}
	slices.SortFunc(out.FoundIn, func(a, b jsonPlace) int { return strings.Compare(a.Location, b.Location) })
	for _, p := range out.FoundIn {
		slices.Sort(p.Files)
	}
	return out
}

// jsonText encodes v on one line, with < > and & as they are.
func jsonText(v any) (string, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

func anys(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}
