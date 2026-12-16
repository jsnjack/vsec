package report

import (
	"cmp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/ranges"
)

// The open vulnerabilities fall in two groups that every report leads with.
// Fixable ones have a released fix the product can take, and the fix plan
// groups them by the change that fixes them: the number to keep at 0. Those
// with no fix yet wait for a distribution update, an update of the RPM that
// bundles them, or a fix upstream, and are grouped by package version.

// change is one change to the product that fixes fixable vulnerabilities:
// an upgrade of one package to the version that fixes them all, a newer Go
// for the standard library, or a rebuild with the distribution's updates.
type change struct {
	ecosystem string
	pkg       string   // "" for a rebuild
	pkgs      []string // for a rebuild, the packages it updates
	from      []string // the versions found now
	to        string   // the version that fixes them all; "" for a rebuild
	step      string   // the largest version step it takes: a fix route
	rpm       string   // the third-party RPM the package is built into
	rows      []int    // the vulnerabilities it fixes: indexes in the rows planOf was given
	// neededBy are the packages that need it where it was found, those that
	// hold it back first; filled in by plan.readNeeds.
	neededBy []dependent
}

// dependent is a package that needs the one a change upgrades.
type dependent struct {
	pkg, version string
	requires     string // the range it declares, "" when not recorded
	marker       string // the environment its requirement is limited to
	allows       bool   // the range allows the version the change moves to
	known        bool   // whether allows is known
}

// holds reports whether the change fails unless d is upgraded with it.
func (d dependent) holds() bool { return d.known && !d.allows }

// heldBack says which of ds do not allow the version the package moves to,
// one line each.
func heldBack(ds []dependent) []string {
	var out []string
	for _, d := range ds {
		if d.holds() {
			out = append(out, "held back by "+d.pkg+" "+d.version+", which needs "+d.requires)
		}
	}
	return out
}

// readNeeds fills in which packages need the one each change upgrades. An
// upgrade another package's range does not allow fails, or leaves the old
// copy in place, until that one moves too.
func (p plan) readNeeds(vs []row, list []findings.Finding, needs needs) {
	for k := range p.changes {
		if c := &p.changes[k]; c.step != routeRebuild && c.rpm == "" {
			c.neededBy = needs.of(vs, c.rows, list, c.to)
		}
	}
}

// needs holds which packages need each package a scan read: see needKey.
type needs map[string][]inventory.Need

func needKey(location, ecosystem, name, version string) string {
	return strings.Join([]string{clean(location), ecosystem, clean(name), clean(version)}, "\x00")
}

func needsIn(pkgs []Installed) needs {
	out := needs{}
	for _, i := range pkgs {
		if len(i.NeededBy) > 0 {
			k := needKey(i.Location, i.Ecosystem, i.Name, i.Version)
			out[k] = append(out[k], i.NeededBy...)
		}
	}
	return out
}

// of gives the packages that need the package of rows, indexes in vs, where
// its open findings are, those that do not allow the version to first.
func (ns needs) of(vs []row, rows []int, list []findings.Finding, to string) []dependent {
	var out []dependent
	for _, i := range rows {
		for _, m := range vs[i].members {
			f := list[m]
			if !isOpen(f) {
				continue
			}
			for _, n := range ns[needKey(f.Location, f.Ecosystem, f.Package, f.Version)] {
				d := dependent{pkg: clean(n.Name), version: clean(n.Version), requires: clean(n.Requires), marker: clean(n.Marker)}
				if n.Marker == "" {
					d.allows, d.known = ranges.Allows(f.Ecosystem, n.Requires, to)
				}
				if !slices.Contains(out, d) {
					out = append(out, d)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b dependent) int {
		if a.holds() != b.holds() {
			if a.holds() {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(a.pkg, b.pkg), compareVersions(a.version, b.version), strings.Compare(a.requires, b.requires))
	})
	return out
}

// title names the change: "golang.org/x/net v0.59.0 → v0.64.0".
func (c change) title() string {
	switch {
	case c.step == routeRebuild:
		names := c.pkgs
		if len(names) > 3 {
			names = append(slices.Clone(names[:3]), display.Count(len(c.pkgs)-3)+" more")
		}
		return "Rebuild with the distribution's updates: " + strings.Join(names, ", ")
	case c.pkg == "stdlib" && strings.HasPrefix(c.ecosystem, "go"):
		return "Build with Go " + strings.TrimPrefix(c.to, "go")
	}
	s := c.pkg + " " + strings.Join(c.from, ", ") + " → " + c.to
	if c.rpm != "" {
		s += " in the RPM " + c.rpm
	}
	return s
}

// waiting is one package version whose open vulnerabilities have no fix the
// product can take yet.
type waiting struct {
	ecosystem string
	pkg       string
	version   string
	pkgs      []string  // the other binary packages of its source package
	rpm       string    // the distribution's RPM that bundles it
	waitsFor  string    // what has to happen first: "a Fedora update"
	upstream  string    // the newest version upstream fixed one of them in
	testing   int       // how many of its rows a Fedora update in testing fixes
	expected  time.Time // when the last of those is likely to reach stable; zero when one has no date
	wontFix   int       // how many of its rows the vendor will not fix
	rows      []int
}

// text says what the package waits for, the upstream fix if any, and how
// many of its vulnerabilities the vendor will not fix.
func (w waiting) text() string {
	if w.wontFix == len(w.rows) {
		return "nothing: the vendor will not fix them"
	}
	s := w.waitsFor
	if w.testing > 0 {
		if w.testing == len(w.rows) {
			s += ", in testing"
		} else {
			s += ", " + strconv.Itoa(w.testing) + " of " + strconv.Itoa(len(w.rows)) + " in testing"
		}
		if !w.expected.IsZero() {
			s += ", expected about " + w.expected.UTC().Format(time.DateOnly)
		}
	}
	if w.upstream != "" && w.testing < len(w.rows) {
		s += ", fixed upstream in " + w.upstream
	}
	if w.wontFix > 0 {
		s += " · " + strconv.Itoa(w.wontFix) + " won't fix"
	}
	return s
}

// plan is the fix plan of a list of findings and the packages with no fix
// yet, each ordered by what it fixes: known exploited first, then the worst
// severity, then how many, then the highest EPSS.
type plan struct {
	changes []change
	waiting []waiting
	change  []int // per row: its change, or -1
	wait    []int // per row: its package with no fix yet, or -1
}

// planOf groups the open rows of vs, the vulnerabilities of list.
func planOf(vs []row, list []findings.Finding) plan {
	p := plan{change: make([]int, len(vs)), wait: make([]int, len(vs))}
	changeAt, waitAt := map[string]int{}, map[string]int{}
	for i, r := range vs {
		p.change[i], p.wait[i] = -1, -1
		if r.state() != stateOpen {
			continue
		}
		if r.fixable {
			route, to := rowFix(r, list)
			rpm := ""
			for _, m := range r.members {
				if f := list[m]; f.ThirdPartyRPM && fixRoute(f) != "" {
					rpm = f.RPM
				}
			}
			key := r.ecosystem + "\x00" + r.pkg + "\x00" + rpm
			if route == routeRebuild {
				key = routeRebuild
			}
			k, ok := changeAt[key]
			if !ok {
				k = len(p.changes)
				changeAt[key] = k
				c := change{ecosystem: r.ecosystem, pkg: r.pkg, rpm: rpm, step: route}
				if route == routeRebuild {
					c.pkg = ""
				}
				p.changes = append(p.changes, c)
			}
			c := &p.changes[k]
			c.rows = append(c.rows, i)
			p.change[i] = k
			if route == routeRebuild && !slices.Contains(c.pkgs, r.pkg) {
				c.pkgs = append(c.pkgs, r.pkg)
			}
			if route != routeRebuild {
				if v := displayVersion(r.version); !slices.Contains(c.from, v) {
					c.from = append(c.from, v)
				}
				if c.to == "" || compareVersions(to, c.to) > 0 {
					c.to = to
				}
			}
			continue
		}
		w := waitingOf(r, list)
		key := w.ecosystem + "\x00" + w.pkg + "\x00" + w.version + "\x00" + w.rpm
		k, ok := waitAt[key]
		if !ok {
			k = len(p.waiting)
			waitAt[key] = k
			first := w
			first.testing, first.expected = 0, time.Time{} // counted below, per row
			p.waiting = append(p.waiting, first)
		}
		g := &p.waiting[k]
		g.rows = append(g.rows, i)
		p.wait[i] = k
		if w.waitsFor == "" {
			g.wontFix++
		} else if g.waitsFor == "" {
			g.waitsFor = w.waitsFor
		}
		if w.testing > 0 {
			switch {
			case g.testing == 0:
				g.expected = w.expected
			case g.expected.IsZero() || w.expected.IsZero():
				g.expected = time.Time{}
			case w.expected.After(g.expected):
				g.expected = w.expected
			}
			g.testing++
		}
		if w.upstream != "" && (g.upstream == "" || compareVersions(w.upstream, g.upstream) > 0) {
			g.upstream = w.upstream
		}
	}
	for i := range p.changes {
		c := &p.changes[i]
		if c.step == routeRebuild {
			continue
		}
		sort.Slice(c.from, func(a, b int) bool { return compareVersions(c.from[a], c.from[b]) < 0 })
		c.step = ""
		for _, v := range c.from {
			if s := versionStep(v, c.to); c.step == "" || routeRank[s] > routeRank[c.step] {
				c.step = s
			}
		}
	}
	order := func(a, b []int, ta, tb string) bool {
		x, y := weigh(vs, list, a), weigh(vs, list, b)
		switch {
		case x.kev != y.kev:
			return x.kev > y.kev
		case x.worst != y.worst:
			return x.worst > y.worst
		case len(a) != len(b):
			return len(a) > len(b)
		case x.epss != y.epss:
			return x.epss > y.epss
		}
		return ta < tb
	}
	cOrder := make([]int, len(p.changes))
	for i := range cOrder {
		cOrder[i] = i
	}
	sort.SliceStable(cOrder, func(i, j int) bool {
		a, b := p.changes[cOrder[i]], p.changes[cOrder[j]]
		return order(a.rows, b.rows, a.title(), b.title())
	})
	wOrder := make([]int, len(p.waiting))
	for i := range wOrder {
		wOrder[i] = i
	}
	sort.SliceStable(wOrder, func(i, j int) bool {
		a, b := p.waiting[wOrder[i]], p.waiting[wOrder[j]]
		return order(a.rows, b.rows, a.pkg+" "+a.version, b.pkg+" "+b.version)
	})
	p.changes = reorder(p.changes, cOrder, p.change)
	p.waiting = reorder(p.waiting, wOrder, p.wait)
	return p
}

// reorder puts items in order and points each row's index at the moved item.
func reorder[T any](items []T, order []int, of []int) []T {
	out := make([]T, len(items))
	moved := make([]int, len(items))
	for to, from := range order {
		out[to] = items[from]
		moved[from] = to
	}
	for i, k := range of {
		if k >= 0 {
			of[i] = moved[k]
		}
	}
	return out
}

// weight is what orders changes and packages: their known exploited
// vulnerabilities, the worst severity and the highest EPSS.
type weight struct {
	kev   int
	worst findings.Severity
	epss  float64
}

func weigh(vs []row, list []findings.Finding, rows []int) weight {
	var w weight
	for _, i := range rows {
		r := vs[i]
		if r.kev {
			w.kev++
		}
		w.worst = max(w.worst, r.severity)
		for _, m := range r.members {
			w.epss = max(w.epss, list[m].EPSS)
		}
	}
	return w
}

// rowFix gives the cheapest fix route of r's findings and the version it
// leads to, as the HTML report's Fix column shows them.
func rowFix(r row, list []findings.Finding) (route, to string) {
	for _, m := range r.members {
		f := list[m]
		if rt := fixRoute(f); rt != "" && (route == "" || routeRank[rt] < routeRank[route]) {
			route, to = rt, fixTarget(f, rt)
		}
	}
	return route, to
}

// waitingOf says what an open row without a fix the product can take waits
// for, from its first open finding: "" when the vendor will not fix it.
func waitingOf(r row, list []findings.Finding) waiting {
	w := waiting{ecosystem: r.ecosystem, pkg: r.pkg, version: displayVersion(r.version), pkgs: r.pkgs}
	var f findings.Finding
	for _, m := range r.members {
		if isOpen(list[m]) {
			f = list[m]
			break
		}
	}
	switch {
	case f.RPM != "" && !f.ThirdPartyRPM:
		w.rpm = f.RPM
		w.waitsFor = "an RPM update of " + f.RPM
		if f.FixState == findings.FixAvailable {
			w.upstream = firstVersion(releasedFix(f))
		}
	case f.NoDistroFix != "":
		w.waitsFor = "a Fedora update"
		w.upstream = f.FixedUpstream
		if f.FixInTesting != "" {
			w.testing, w.expected = 1, f.FixExpected
		}
	case f.FixState == findings.FixWontFix:
		// Counted by planOf; the package waits for nothing.
	case f.FixState == findings.FixAvailable:
		w.waitsFor = "a release with the fix"
	case f.FixState == findings.FixNone:
		w.waitsFor = "a fix: none released yet"
	default:
		w.waitsFor = "a fix: unknown whether there is one"
	}
	return w
}

// firstVersion gives the lowest of comma-separated versions.
func firstVersion(vs string) string {
	parts := strings.Split(vs, ", ")
	slices.SortFunc(parts, compareVersions)
	return parts[0]
}

// compareVersions orders versions by their leading numbers, then as text.
func compareVersions(a, b string) int {
	x, y := numbers(a), numbers(b)
	if c := slices.Compare(x, y); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// writePlan prints the fix plan, one line per change, and the packages with
// no fix yet, one line per package version, with the vulnerabilities of each.
func writePlan(b *strings.Builder, p painter, vs []row, pl plan) {
	fixable, noFix := 0, 0
	for i := range vs {
		if pl.change[i] >= 0 {
			fixable++
		} else if pl.wait[i] >= 0 {
			noFix++
		}
	}
	if fixable+noFix == 0 {
		return
	}
	head := "\n  " + p.paint(ansiBold, "Fixable") + " " + display.Count(fixable)
	if fixable == 0 {
		b.WriteString(head + p.paint(ansiDim, " · nothing the product can fix now") + "\n")
	} else {
		b.WriteString(head + p.paint(ansiDim, " · "+display.Plural(len(pl.changes), "changes")) + "\n")
		titles := make([]string, len(pl.changes))
		for i, c := range pl.changes {
			titles[i] = c.title()
		}
		titleW := columnWidth(titles, "Change", 56)
		b.WriteString(p.paint(ansiDim, "    "+pad("Change", titleW)+"  "+pad("Step", 7)+"  "+padLeft("Fixes", 5)+"  "+pad("Worst", 12)+"  Found in") + "\n")
		for i, c := range pl.changes {
			b.WriteString("    " + pad(titles[i], titleW) + "  " + pad(c.step, 7) + "  " + padLeft(display.Count(len(c.rows)), 5) + "  " +
				groupLine(p, vs, c.rows, c.ecosystem) + "\n")
			for _, h := range heldBack(c.neededBy) {
				b.WriteString("      " + p.paint(ansiYellow, h) + "\n")
			}
		}
	}
	if noFix == 0 {
		return
	}
	b.WriteString("\n  " + p.paint(ansiBold, "No fix yet") + " " + display.Count(noFix) + p.paint(ansiDim, " · "+display.Plural(len(pl.waiting), "packages")) + "\n")
	names, texts := make([]string, len(pl.waiting)), make([]string, len(pl.waiting))
	for i, w := range pl.waiting {
		names[i], texts[i] = w.pkg+" "+w.version, w.text()
	}
	nameW, textW := columnWidth(names, "Package", 44), columnWidth(texts, "Waits for", 56)
	b.WriteString(p.paint(ansiDim, "    "+pad("Package", nameW)+"  "+pad("Waits for", textW)+"  "+padLeft("Vulns", 5)+"  "+pad("Worst", 12)+"  Found in") + "\n")
	for i, w := range pl.waiting {
		b.WriteString("    " + pad(names[i], nameW) + "  " + pad(texts[i], textW) + "  " + padLeft(display.Count(len(w.rows)), 5) + "  " +
			groupLine(p, vs, w.rows, w.ecosystem) + "\n")
	}
}

// groupLine gives the worst severity of rows, where they were found and
// their ids, the end of a line of the fix plan.
func groupLine(p painter, vs []row, rows []int, ecosystem string) string {
	worst, kev := findings.Unknown, false
	for _, i := range rows {
		worst = max(worst, vs[i].severity)
		kev = kev || vs[i].kev
	}
	text := worst.String()
	if kev {
		text += " KEV"
	}
	cell := p.paint(severityColor(worst), text) + strings.Repeat(" ", max(0, 12-len(text)))
	return cell + "  " + where(p, groupRow(vs, rows, ecosystem)) + "  " + p.paint(ansiDim, groupIDs(p, vs, rows))
}

// groupRow joins the locations of rows into one row, for where.
func groupRow(vs []row, rows []int, ecosystem string) row {
	g := row{ecosystem: ecosystem}
	seen := map[string]bool{}
	for _, i := range rows {
		r := vs[i]
		g.inFiles, g.inImages = g.inFiles || r.inFiles, g.inImages || r.inImages
		for _, l := range r.locations {
			if !seen[l] {
				seen[l] = true
				g.locations = append(g.locations, l)
			}
		}
	}
	sort.Strings(g.locations)
	return g
}

// groupIDs names the vulnerabilities of rows, most severe first, with the
// distribution's advisory that fixes an RPM's.
func groupIDs(p painter, vs []row, rows []int) string {
	ids := make([]string, len(rows))
	for k, i := range rows {
		ids[k] = p.link(URL(vs[i].id), idText(vs[i]))
		if a := vs[i].advisory; a != "" && vs[i].ecosystem == "rpm" {
			ids[k] = p.link(URL(a), a) + " " + ids[k]
		}
	}
	return strings.Join(ids, ", ")
}

// columnWidth is the width of a column of values under head, at most limit.
func columnWidth(values []string, head string, limit int) int {
	w := utf8.RuneCountInString(head)
	for _, v := range values {
		w = max(w, min(utf8.RuneCountInString(v), limit))
	}
	return w
}

func padLeft(s string, n int) string {
	return strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s))) + s
}

// writeNotCounted prints the vulnerabilities found but not counted as open:
// not shipped, not used or not affected, one dim line each.
func writeNotCounted(b *strings.Builder, p painter, vs []row) {
	var rest []row
	for _, r := range vs {
		if r.state() != stateOpen {
			rest = append(rest, r)
		}
	}
	if len(rest) == 0 {
		return
	}
	pkgW, idW := len("Package"), len("Vulnerability")
	for _, r := range rest {
		pkgW = max(pkgW, min(utf8.RuneCountInString(r.pkg+" "+displayVersion(r.version)), 44))
		idW = max(idW, min(utf8.RuneCountInString(idText(r)), 30))
	}
	b.WriteString("\n  " + p.paint(ansiBold, "Not counted") + " " + display.Count(len(rest)) + p.paint(ansiDim, " · not shipped, not used or not affected") + "\n")
	b.WriteString(p.paint(ansiDim, "    "+pad("Package", pkgW)+"  "+pad("Vulnerability", idW)+"  "+pad("Status", 26)+"  Found in") + "\n")
	for _, r := range rest {
		b.WriteString(p.paint(ansiDim, "    "+pad(r.pkg+" "+displayVersion(r.version), pkgW)+"  "+pad(idText(r), idW)+"  "+pad(r.fix, 26)+"  "+where(painter(false), r)) + "\n")
	}
}

// worstText gives the worst severity of rows, with KEV when one is known
// exploited: "Critical, KEV".
func worstText(vs []row, rows []int) string {
	worst, kev := findings.Unknown, false
	for _, i := range rows {
		worst = max(worst, vs[i].severity)
		kev = kev || vs[i].kev
	}
	if kev {
		return worst.String() + ", KEV"
	}
	return worst.String()
}
