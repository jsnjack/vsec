package report

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Versions lists the versions of every package a scan read, by ecosystem
// and name, and for distribution packages by source package too, so that a
// comparison can say what a package became.
type Versions map[string]map[string]bool

func versionKey(eco, name string) string { return eco + "\x00" + name }

// Add records the versions of pkgs.
func (v Versions) Add(pkgs []inventory.Package) {
	for _, p := range pkgs {
		version := p.Version
		if p.Epoch != nil && *p.Epoch != 0 {
			version = strconv.Itoa(*p.Epoch) + ":" + version
		}
		v.add(versionKey(p.Ecosystem, p.Name), version)
		if src := sourceName(p.SourceRPM); src != "" && src != p.Name {
			v.add(versionKey(p.Ecosystem, src), version)
		}
	}
}

func (v Versions) add(key, version string) {
	if v[key] == nil {
		v[key] = map[string]bool{}
	}
	v[key][version] = true
}

// sourceName is the name of a source RPM file: curl-8.18.0-6.fc44.src.rpm
// → curl.
func sourceName(file string) string {
	s, ok := strings.CutSuffix(file, ".src.rpm")
	if !ok {
		return ""
	}
	for range 2 {
		i := strings.LastIndex(s, "-")
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}

// Kinds of change between two scans.
const (
	ChangeFixed = "fixed" // open in A, not in B
	ChangeNew   = "new"   // open in B, not in A
	ChangeOpen  = "open"  // open in both
)

// Change is one vulnerability in a comparison of two scans, matched by its
// package and any of its ids whatever the package's version: an upgrade that
// still has it leaves it open.
type Change struct {
	Kind      string
	Severity  findings.Severity
	Ecosystem string
	Package   string
	ID        string // the vulnerability, a CVE where it has one
	Others    int    // the other ids of the same advisory
	Advisory  string
	KEV       bool
	A, B      []string // the package's versions in A and in B; none where it is not
	Note      string   // why a vulnerability that is not open on one side is not
	Where     []string // where it was found: in A when fixed, otherwise in B
	Fix       string   // the fix, on the side where it is open
	inImages  bool
	inFiles   bool
	fromA     bool // the row is A's, as fixed ones are; otherwise B's
	row       int  // the index of the row in its side's vulnerabilities
}

// Diff compares two scans that were matched against the same data.
type Diff struct {
	A, B    Header
	Matched string // the data both were matched against
	Changes []Change
}

// Count returns how many vulnerabilities were fixed, are new and are still
// open.
func (d Diff) Count() (fixed, added, open int) {
	for _, c := range d.Changes {
		switch c.Kind {
		case ChangeFixed:
			fixed++
		case ChangeNew:
			added++
		case ChangeOpen:
			open++
		}
	}
	return fixed, added, open
}

// side is one scan's vulnerabilities as the report's rows, one package
// version each, with the ids that match them across scans.
type side struct {
	rows  []row
	ids   [][]string         // the ids that match each row to the other scan's rows
	index map[string][]int   // package and id → the rows that have it
	list  []findings.Finding // the findings the rows group
	read  Versions           // every package version the scan read
}

func sideOf(list []findings.Finding, read Versions) side {
	s := side{rows: vulnerabilities(list), index: map[string][]int{}, list: list, read: read}
	for i, r := range s.rows {
		ids := matchIDs(list, r)
		s.ids = append(s.ids, ids)
		for _, id := range ids {
			k := packageKey(list[r.members[0]]) + "\x00" + id
			s.index[k] = append(s.index[k], i)
		}
	}
	return s
}

// matchIDs returns the ids that match row r across scans: every id of its
// findings and what ties them to other ids of the same vulnerability. A
// distribution's advisory is left out, because each release has its own:
// Fedora 43 and 44 fix the same CVE in different updates.
func matchIDs(list []findings.Finding, r row) []string {
	advisory := map[string]bool{}
	for _, i := range r.members {
		if f := list[i]; distroEcosystems[f.Ecosystem] && f.Advisory != "" {
			advisory[f.Advisory] = true
		}
	}
	set := map[string]bool{}
	for _, i := range r.members {
		for _, id := range findings.Identifiers(list[i]) {
			if !advisory[id] {
				set[id] = true
			}
		}
	}
	if len(set) == 0 {
		set[r.id] = true
	}
	return keys(set)
}

// matching returns the rows of s that are the same vulnerability as row i of
// o: the same package, whatever its version, and any id in common.
func (s side) matching(o side, i int) []int {
	pkg := packageKey(o.list[o.rows[i].members[0]])
	seen := map[int]bool{}
	var out []int
	for _, id := range o.ids[i] {
		for _, j := range s.index[pkg+"\x00"+id] {
			if !seen[j] {
				seen[j] = true
				out = append(out, j)
			}
		}
	}
	sort.Ints(out)
	return out
}

// anyOpen reports whether one of the rows of s is open.
func (s side) anyOpen(rows []int) bool {
	return slices.ContainsFunc(rows, func(j int) bool { return s.rows[j].open })
}

// versionsOf returns the versions of f's package on side s: those of the
// rows of the same vulnerability, or else those the scan read.
func (s side) versionsOf(rows []int, f findings.Finding) []string {
	var out []string
	for _, j := range rows {
		for _, i := range s.rows[j].members {
			if m := s.list[i]; m.Package == f.Package && !slices.Contains(out, m.Version) {
				out = append(out, m.Version)
			}
		}
	}
	if len(out) > 0 {
		sort.Strings(out)
		return out
	}
	for _, name := range []string{f.Package, groupName(f)} {
		if set := s.read[versionKey(f.Ecosystem, name)]; len(set) > 0 {
			return slices.Sorted(maps.Keys(set))
		}
	}
	return nil
}

// groupName is the package a row stands for: the source package of
// distribution packages, as the report groups them.
func groupName(f findings.Finding) string {
	if distroEcosystems[f.Ecosystem] && f.SourcePackage != "" {
		return f.SourcePackage
	}
	return f.Package
}

// packageKey names the package of a row across scans, never its version.
func packageKey(f findings.Finding) string { return f.Ecosystem + "\x00" + groupName(f) }

// Compare lists what B fixed, what it added and what is still open, from
// two scans matched against the same data. A vulnerability is matched by its
// package and any of its ids whatever the version, and counted as the
// report's rows are, once per package version: a fixed one by its versions
// in A, a new or still open one by those in B, so the new and still open add
// up to B's open vulnerabilities. va and vb are the versions each scan read,
// to say what a package became.
func Compare(a, b []findings.Finding, va, vb Versions) []Change {
	sa, sb := sideOf(a, va), sideOf(b, vb)
	var out []Change
	add := func(kind string, s, other side, i int, matches []int, otherName string) {
		r := s.rows[i]
		f := s.list[r.members[0]]
		c := Change{Kind: kind, Severity: r.severity, Ecosystem: f.Ecosystem, Package: r.pkg, ID: r.id, Others: r.others,
			Advisory: r.advisory, KEV: r.kev, Where: r.locations, Fix: r.fix, inImages: r.inImages, inFiles: r.inFiles,
			fromA: kind == ChangeFixed, row: i}
		mine, theirs := []string{f.Version}, other.versionsOf(matches, f)
		if slices.Contains(theirs, f.Version) {
			theirs = mine // the same version is on both sides
		}
		if kind == ChangeFixed {
			c.A, c.B = mine, theirs
		} else {
			c.A, c.B = theirs, mine
		}
		if kind != ChangeOpen {
			c.Note = otherNote(other, matches, theirs, otherName)
		}
		out = append(out, c)
	}
	for i, r := range sa.rows {
		if m := sb.matching(sa, i); r.open && !sb.anyOpen(m) {
			add(ChangeFixed, sa, sb, i, m, "B")
		}
	}
	for i, r := range sb.rows {
		if !r.open {
			continue
		}
		m := sa.matching(sb, i)
		kind := ChangeNew
		if sa.anyOpen(m) {
			kind = ChangeOpen
		}
		add(kind, sb, sa, i, m, "A")
	}
	rank := map[string]int{ChangeFixed: 0, ChangeNew: 1, ChangeOpen: 2}
	sort.SliceStable(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Kind != y.Kind {
			return rank[x.Kind] < rank[y.Kind]
		}
		if x.Severity != y.Severity {
			return x.Severity > y.Severity
		}
		if x.Package != y.Package {
			return x.Package < y.Package
		}
		return x.ID < y.ID
	})
	return out
}

// otherNote says why a vulnerability open on one side is not open on the
// other: found there but not open (not shipped, not affected), or no such
// package there. An upgrade needs no note: the versions show it. matches
// are the other side's rows of the same vulnerability.
func otherNote(other side, matches []int, versions []string, name string) string {
	if len(matches) > 0 {
		return other.rows[matches[0]].fix + " in " + name
	}
	if len(versions) == 0 {
		return "no such package in " + name
	}
	return ""
}

// versionText names a package's versions on one side.
func versionText(v []string) string {
	switch len(v) {
	case 0:
		return "none"
	case 1, 2:
		out := make([]string, len(v))
		for i, x := range v {
			out[i] = displayVersion(x)
		}
		return strings.Join(out, ", ")
	}
	return strconv.Itoa(len(v)) + " versions"
}

func (c Change) versions() string {
	if slices.Equal(c.A, c.B) {
		return versionText(c.A) + " → same"
	}
	return versionText(c.A) + " → " + versionText(c.B)
}

func (c Change) idText() string {
	return idText(row{id: c.ID, others: c.Others, kev: c.KEV})
}

func (c Change) where(p painter) string {
	parts := []string{c.Ecosystem}
	if c.Advisory != "" && c.Ecosystem == "rpm" {
		parts = append(parts, p.link(URL(c.Advisory), c.Advisory))
	}
	if len(c.Where) > 0 {
		parts = append(parts, locationText(row{locations: c.Where, inImages: c.inImages, inFiles: c.inFiles}))
	}
	if c.Note != "" {
		parts = append(parts, c.Note)
	}
	return strings.Join(parts, " · ")
}

// DiffText is the comparison's result line: how many vulnerabilities B
// fixed, added and still has.
func DiffText(d Diff) string {
	fixed, added, open := d.Count()
	return display.Count(fixed) + " fixed · " + display.Count(added) + " new · " + display.Count(open) + " still open"
}

// DiffTerminal prints a comparison: the two sides and the data both were
// matched against, then the fixed, new and still open vulnerabilities by
// severity, and the result line. Lines longer than width columns are cut.
func DiffTerminal(w io.Writer, color bool, width int, d Diff) error {
	d = cleanDiff(d)
	p := painter(color)
	var b strings.Builder
	b.WriteString("\n  " + p.paint(ansiBold, "Diff") + p.paint(ansiDim, " · both "+d.Matched) + "\n")
	for _, s := range []struct {
		name string
		h    Header
	}{{"A", d.A}, {"B", d.B}} {
		line := "  " + p.paint(ansiBold, s.name) + "  " + s.h.Title
		if len(s.h.Details) > 0 {
			line += p.paint(ansiDim, " · "+strings.Join(s.h.Details, " · "))
		}
		b.WriteString(line + "\n")
	}
	sevW, pkgW, verW, idW := len("Severity"), len("Package"), len("A → B"), len("Vulnerability")
	for _, c := range d.Changes {
		pkgW = max(pkgW, utf8.RuneCountInString(c.Package))
		verW = max(verW, utf8.RuneCountInString(c.versions()))
		idW = max(idW, utf8.RuneCountInString(c.idText()))
	}
	pkgW, verW, idW = min(pkgW, 30), min(verW, 40), min(idW, 30)
	if len(d.Changes) > 0 {
		b.WriteString("\n" + p.paint(ansiDim, "    "+pad("Severity", sevW)+"  "+pad("Package", pkgW)+"  "+pad("A → B", verW)+"  "+pad("Vulnerability", idW)+"  Found in") + "\n")
	}
	titles := map[string]string{ChangeFixed: "Fixed in B", ChangeNew: "New in B", ChangeOpen: "Still open"}
	for _, kind := range []string{ChangeFixed, ChangeNew, ChangeOpen} {
		var group []Change
		for _, c := range d.Changes {
			if c.Kind == kind {
				group = append(group, c)
			}
		}
		b.WriteString("\n  " + p.paint(ansiBold, titles[kind]) + " " + display.Count(len(group)) + "\n")
		for _, c := range group {
			id := p.link(URL(c.ID), c.idText()) + strings.Repeat(" ", max(0, idW-utf8.RuneCountInString(c.idText())))
			sev := p.paint(severityColor(c.Severity), pad(c.Severity.String(), sevW))
			line := "    " + sev + "  " + pad(c.Package, pkgW) + "  " + pad(c.versions(), verW) + "  " + id + "  " + c.where(p)
			if kind == ChangeOpen {
				line = p.paint(ansiDim, line)
			}
			b.WriteString(line + "\n")
		}
	}
	_, added, _ := d.Count()
	mark, code := "✓", ansiBold+ansiGreen
	if added > 0 {
		mark, code = "!", ansiYellow
	}
	b.WriteString("\n" + p.paint(code, "  "+mark+" "+DiffText(d)) + "\n")
	out := b.String()
	if width > 0 {
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			lines[i] = clip(l, width)
		}
		out = strings.Join(lines, "\n")
	}
	if _, err := io.WriteString(w, out); err != nil {
		return fmt.Errorf("write diff: %w", err)
	}
	return nil
}

// cleanDiff returns a copy of d whose text is cleaned for printing.
func cleanDiff(d Diff) Diff {
	d.A, d.B, d.Matched = cleanHeader(d.A), cleanHeader(d.B), clean(d.Matched)
	changes := make([]Change, len(d.Changes))
	for i, c := range d.Changes {
		c.Kind, c.Ecosystem, c.Package, c.ID, c.Advisory, c.Note, c.Fix = clean(c.Kind), clean(c.Ecosystem), clean(c.Package), clean(c.ID), clean(c.Advisory), clean(c.Note), clean(c.Fix)
		c.A, c.B, c.Where = cleanAll(c.A), cleanAll(c.B), cleanAll(c.Where)
		changes[i] = c
	}
	d.Changes = changes
	return d
}

// DiffTSVHeader names the columns of a comparison's TSV output.
var DiffTSVHeader = []string{"change", "severity", "id", "other_ids", "ecosystem", "package", "versions_a", "versions_b", "note", "kev", "advisory", "fix", "found_in", "url"}

// DiffTSV prints one tab-separated row per vulnerability of a comparison,
// with a header row. Lists are comma-separated.
func DiffTSV(w io.Writer, d Diff) error {
	var b strings.Builder
	b.WriteString(strings.Join(DiffTSVHeader, "\t") + "\n")
	for _, c := range d.Changes {
		fields := []string{c.Kind, strings.ToLower(c.Severity.String()), c.ID, strconv.Itoa(c.Others), c.Ecosystem, c.Package,
			strings.Join(c.A, ","), strings.Join(c.B, ","), c.Note, strconv.FormatBool(c.KEV), c.Advisory, c.Fix, strings.Join(c.Where, ","), URL(c.ID)}
		for i := range fields {
			fields[i] = clean(fields[i])
		}
		b.WriteString(strings.Join(fields, "\t") + "\n")
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write diff: %w", err)
	}
	return nil
}

// DiffMarkdown writes a comparison as the Markdown summary of a CI job: the
// two sides, the counts, and the new, fixed and still open vulnerabilities
// as the terminal lists them, new first, as a review reads them.
func DiffMarkdown(w io.Writer, d Diff) error {
	d = cleanDiff(d)
	fixed, added, open := d.Count()
	var b strings.Builder
	fmt.Fprintf(&b, "### vsec diff: %s → %s\n\n", mdEscape(d.A.Title), mdEscape(d.B.Title))
	for _, s := range []struct {
		name string
		h    Header
	}{{"A", d.A}, {"B", d.B}} {
		line := "**" + s.name + "** " + mdEscape(s.h.Title)
		if len(s.h.Details) > 0 {
			line += " · " + mdEscape(strings.Join(s.h.Details, " · "))
		}
		b.WriteString(line + "<br>\n")
	}
	b.WriteString("Both " + mdEscape(d.Matched) + "\n\n")
	fmt.Fprintf(&b, "**New in B: %s** · fixed in B: %s · still open: %s\n\n", display.Count(added), display.Count(fixed), display.Count(open))
	if notes := append(slices.Clone(d.A.Notes), d.B.Notes...); len(notes) > 0 {
		for _, n := range notes {
			b.WriteString("- ⚠️ " + mdEscape(n) + "\n")
		}
		b.WriteString("\n")
	}
	for _, g := range []struct{ kind, title, open string }{
		{ChangeNew, "New in B", " open"}, {ChangeFixed, "Fixed in B", " open"}, {ChangeOpen, "Still open", ""},
	} {
		var group []Change
		for _, c := range d.Changes {
			if c.Kind == g.kind {
				group = append(group, c)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "<details%s><summary>%s: %s</summary>\n\n", g.open, g.title, display.Count(len(group)))
		b.WriteString("| Severity | Package | A → B | Vulnerability | Found in |\n|---|---|---|---|---|\n")
		for i, c := range group {
			if i == maxSummaryRows {
				fmt.Fprintf(&b, "\n%d more in the full output.\n", len(group)-maxSummaryRows)
				break
			}
			id := mdEscape(c.idText())
			if u := URL(c.ID); u != "" {
				id = "[" + mdEscape(c.ID) + "](" + u + ")" + strings.TrimPrefix(id, mdEscape(c.ID))
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", c.Severity, mdEscape(c.Package), mdEscape(c.versions()), id, mdEscape(c.where(painter(false))))
		}
		b.WriteString("\n</details>\n\n")
	}
	b.WriteString("\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write summary: %w", err)
	}
	return nil
}

// AppendDiffSummary appends a comparison's Markdown summary to every CI
// summary file.
func AppendDiffSummary(d Diff) error {
	return appendSummary(func(w io.Writer) error { return DiffMarkdown(w, d) })
}

// DiffHTML writes a comparison as the HTML report's page: the rows the
// terminal lists, each with its change and the package's versions in A and
// B, and the details, filters and Scanned section of both sides. The fixed
// rows are A's, as they are gone from B; the new and still open rows are B's.
// a and b are the findings the comparison was made from.
func DiffHTML(w io.Writer, d Diff, a, b []findings.Finding, p Page) error {
	pa, pb := pageDataOf(d.A, a, p), pageDataOf(d.B, b, p)
	fixed, added, open := d.Count()
	out := pb
	out.Title = d.A.Title + " → " + d.B.Title
	out.Details = nil
	out.Notes = append(slices.Clone(d.A.Notes), d.B.Notes...)
	out.Diff = &pageDiff{A: pageSide{d.A.Title, d.A.Details}, B: pageSide{d.B.Title, d.B.Details}, Matched: d.Matched, Fixed: fixed, New: added, Open: open}
	out.Rows = []pageRow{}
	// The No fix yet and Packages sections belong to one scan's page.
	out.NoFix, out.Packages = nil, nil
	var rowsA, rowsB []pageRow
	for _, c := range d.Changes {
		from := pb.Rows
		if c.fromA {
			from = pa.Rows
		}
		r := from[c.row]
		r.Change, r.Versions, r.Note = c.Kind, c.versions(), c.Note
		r.NoFix = nil
		out.Rows = append(out.Rows, r)
		if c.fromA {
			rowsA = append(rowsA, r)
		} else {
			rowsB = append(rowsB, r)
		}
	}
	maps.Copy(out.URLs, pa.URLs)
	out.Locations = mergeLocations(locationCounts(a, rowsA, p.Kinds), locationCounts(b, rowsB, p.Kinds))
	out.Roots = append(slices.Clone(pa.Roots), pb.Roots...)
	out.Files = append(slices.Clone(pa.Files), pb.Files...)
	return writePage(w, out.Title, out)
}

// mergeLocations joins the places of two scans, adding up the counts of a
// place both read, such as the same image on both sides, and labels and
// orders them as one scan's.
func mergeLocations(a, b []pageLocation) []pageLocation {
	out := slices.Clone(a)
	for _, l := range b {
		i := slices.IndexFunc(out, func(x pageLocation) bool { return x.Name == l.Name })
		if i < 0 {
			out = append(out, l)
			continue
		}
		m := &out[i]
		m.Open += l.Open
		m.Fixable += l.Fixable
		m.KEV += l.KEV
		for s, n := range l.BySeverity {
			m.BySeverity[s] += n
		}
	}
	sortLocations(out)
	return out
}
