package report

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Verdicts of vsec explain: whether a vulnerability affects one package
// version of one place. Open, not shipped, not used and not affected are the
// report's own states; set aside and fixed come from the records.
const (
	VerdictOpen        = "open"         // reported and open
	VerdictSetAside    = "set aside"    // in a record's range, but a rule kept it out of the findings
	VerdictUndecided   = "cannot tell"  // a record ties it to the package, but no data gives versions to compare
	VerdictNotAffected = "not affected" // reported, but its code is not used or its CVE was rejected
	VerdictNotShipped  = "not shipped"  // reported in a package only tests or development use
	VerdictNotUsed     = "not used"     // reported in a package on a host that nothing uses
	VerdictFixed       = "fixed"        // a record names the package, but its version is outside the record's range
	VerdictNotNamed    = "not named"    // no record names a package of the place
)

// verdictRank orders verdicts from the worst: a place's verdict is that of
// its worst package.
var verdictRank = map[string]int{VerdictOpen: 0, VerdictSetAside: 1, VerdictUndecided: 2, VerdictNotAffected: 3, VerdictNotShipped: 4, VerdictNotUsed: 5, VerdictFixed: 6, VerdictNotNamed: 7}

// Explanation answers whether one vulnerability affects each place a scan
// read, and why: from the findings, the records of the data that name the
// places' packages, and the matches that a rule set aside.
type Explanation struct {
	ID       string            // the id asked about
	IDs      []string          // its ids in every source of the data
	Found    bool              // a source of the data has a record of it
	Status   string            // the CVE record's state when it is not active, such as findings.StatusAnalyzing
	Severity findings.Severity // as the vulnerability's records rate it
	RatedBy  string            // who rated the severity, such as NVD
	Details  findings.Details  // its description and scores
	Header   Header            // what was scanned, and the data it was matched against
	Data     time.Time         // when the data was taken
	Answers  []Answer          // one per package version and place that a finding or record of it names
	Clear    []string          // the places whose packages no record names
	Named    []findings.Record // what the data names, whatever the places hold
	// ThirdParty are the places' RPMs their distribution did not build: no
	// distribution's data names them, and only what vsec found inside them
	// is checked.
	ThirdParty []ThirdPartyRPM
}

// Answer is the verdict for one package version in one place.
type Answer struct {
	Location  string
	Ecosystem string
	Package   string
	Version   string
	Source    string // the RPM source package, which groups its binary packages
	Verdict   string
	// Why says what decided a verdict from a finding, as the report's status
	// column writes it, or the rules that set a match aside.
	Why     []string
	Finding *findings.Finding
	// Records are the records that name the package: those that decide
	// first, then those that only cross-check, such as Grype's copy of
	// Fedora's data where vsec's own decides.
	Records []findings.Record
	// Checks is how many of Records decide; the rest cross-check.
	Checks int
}

// Explain gives the verdict for each package version of the places that a
// finding, record or set-aside match of the vulnerability names, and the
// places whose packages none names. keep tells the vulnerability's ids.
func Explain(keep func(ids []string) bool, places []string, list []findings.Finding, records []findings.Record, aside []findings.SetAside) ([]Answer, []string) {
	type entry struct {
		answer Answer
		fs     []findings.Finding
		rs     []findings.Record
		aside  []string
	}
	entries := map[string]*entry{}
	var order []string
	at := func(f findings.Finding) *entry {
		k := f.Location + "\x00" + findings.PackageKey(f.Ecosystem, f.Package, f.Version)
		e := entries[k]
		if e == nil {
			e = &entry{answer: Answer{Location: f.Location, Ecosystem: f.Ecosystem, Package: f.Package, Version: f.Version, Source: f.SourcePackage}}
			entries[k] = e
			order = append(order, k)
		}
		if e.answer.Source == "" {
			e.answer.Source = f.SourcePackage
		}
		return e
	}
	for _, f := range list {
		if keep(findings.Identifiers(f)) {
			e := at(f)
			e.fs = append(e.fs, f)
		}
	}
	for _, r := range records {
		if keep(append([]string{r.ID}, r.Aliases...)) {
			e := at(r.Finding)
			e.rs = append(e.rs, r)
		}
	}
	for _, a := range aside {
		if keep(findings.Identifiers(a.Finding)) {
			e := at(a.Finding)
			e.aside = append(e.aside, a.Reason)
		}
	}
	named := map[string]bool{}
	var out []Answer
	for _, k := range order {
		e := entries[k]
		a := e.answer
		switch {
		case len(e.fs) > 0:
			f := worstFinding(e.fs)
			a.Finding = &f
			a.Verdict = verdictOf(f)
			a.Why = []string{findingWhy(f)}
			a.Records, a.Checks = deciding(e.rs)
		case len(e.rs) > 0:
			a.Records, a.Checks = deciding(e.rs)
			a.Verdict = VerdictFixed
			switch decide := a.Records[:a.Checks]; {
			case slices.ContainsFunc(decide, func(r findings.Record) bool { return r.Affected }):
				a.Verdict = VerdictSetAside
				a.Why = uniqueSorted(e.aside)
				if len(a.Why) == 0 {
					a.Why = []string{"in the record's range, but no matcher reported it"}
				}
			case slices.ContainsFunc(decide, func(r findings.Record) bool { return r.Undecided }):
				// Fedora's data names fixes only, and NVD gives no versions:
				// vsec cannot tell (fedora.Matcher.Unfixed).
				a.Verdict = VerdictUndecided
			}
		default:
			// A match set aside without its record, as for a vendored
			// package, is still in range.
			a.Verdict, a.Why = VerdictSetAside, uniqueSorted(e.aside)
		}
		named[a.Location] = true
		out = append(out, a)
	}
	slices.SortStableFunc(out, func(x, y Answer) int {
		return cmp.Or(verdictRank[x.Verdict]-verdictRank[y.Verdict], strings.Compare(x.Location, y.Location),
			strings.Compare(x.Package, y.Package), strings.Compare(x.Version, y.Version))
	})
	var clear []string
	for _, p := range places {
		if !named[p] {
			clear = append(clear, p)
		}
	}
	slices.Sort(clear)
	return out, slices.Compact(clear)
}

// worstFinding returns the finding of one package version that gives its
// verdict: an open one before the others.
func worstFinding(fs []findings.Finding) findings.Finding {
	best := fs[0]
	for _, f := range fs[1:] {
		if verdictRank[verdictOf(f)] < verdictRank[verdictOf(best)] {
			best = f
		}
	}
	return best
}

// findingWhy says what decided a finding's verdict: its fix when it is
// open, otherwise why it does not count, as the report's tabs say.
func findingWhy(f findings.Finding) string {
	switch {
	case isOpen(f):
		return fixText(f)
	case !f.Shipped:
		return "not shipped: only tests or development use the package"
	case f.Unused != "":
		return "not used: " + f.Unused
	case rejected(f):
		return "not affected: the CVE was rejected"
	}
	return "not affected: govulncheck found the vulnerable code not used"
}

// verdictOf turns the report's state of a finding into a verdict.
func verdictOf(f findings.Finding) string {
	switch stateOf(f) {
	case stateOpen:
		return VerdictOpen
	case stateNotShipped:
		return VerdictNotShipped
	case stateNotUsed:
		return VerdictNotUsed
	}
	return VerdictNotAffected
}

// deciding orders the records of one package version: those that decide
// first, and returns how many there are. vsec's own Fedora data decides the
// RPMs it has records for; Grype's copy of Fedora's data then only
// cross-checks.
func deciding(rs []findings.Record) ([]findings.Record, int) {
	own := slices.ContainsFunc(rs, func(r findings.Record) bool { return r.Data == findings.DataFedora })
	if !own {
		return rs, len(rs)
	}
	var first, rest []findings.Record
	for _, r := range rs {
		if r.Data == findings.DataFedora {
			first = append(first, r)
		} else {
			rest = append(rest, r)
		}
	}
	return append(first, rest...), len(first)
}

func uniqueSorted(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

// placeVerdicts returns the verdict of each place: that of its worst
// package, or not named.
func (e Explanation) placeVerdicts() map[string]string {
	out := map[string]string{}
	for _, a := range e.Answers {
		if v, ok := out[a.Location]; !ok || verdictRank[a.Verdict] < verdictRank[v] {
			out[a.Location] = a.Verdict
		}
	}
	for _, p := range e.Clear {
		out[p] = VerdictNotNamed
	}
	return out
}

// PlaceCounts counts the places of each verdict.
func PlaceCounts(e Explanation) map[string]int {
	counts := map[string]int{}
	for _, v := range e.placeVerdicts() {
		counts[v]++
	}
	return counts
}

// ExplainResult says in one line whether the vulnerability affects the
// places, and the mark for it: ! when it is open or set aside somewhere, or
// when the data cannot tell.
func ExplainResult(e Explanation) (display.Mark, string) {
	counts := PlaceCounts(e)
	n := len(e.placeVerdicts())
	where := func(k int) string { return placesText(k, e.Header.Unit) }
	switch {
	case counts[VerdictOpen] > 0:
		return display.Warning, e.ID + " is open in " + where(counts[VerdictOpen]) + " of " + display.Count(n)
	case counts[VerdictSetAside] > 0:
		return display.Warning, e.ID + " is in the affected range in " + where(counts[VerdictSetAside]) + ", but a rule kept it out of the findings; see why above"
	case counts[VerdictUndecided] > 0:
		return display.Warning, "vsec cannot tell whether " + e.ID + " affects " + where(counts[VerdictUndecided]) + " of " + display.Count(n) +
			": someone names it for a package they ship, but no data gives versions to compare; see why above"
	case !e.Found:
		return display.Warning, e.ID + " is in none of vsec's data of " + e.Data.UTC().Format("2006-01-02 15:04 UTC") + ": it may be newer than the data, or mistyped; vsec cannot tell"
	case len(e.Answers) == 0 && len(e.Named) == 0:
		return display.Warning, e.ID + " is known, but no record names a package or versions yet" + statusNote(e.Status) + "; vsec cannot tell"
	}
	var parts []string
	// part counts places with a verb that agrees: "1 ships", "2 ship".
	part := func(k int, one, many string) {
		if k == 1 {
			parts = append(parts, "1 "+one)
		} else if k > 1 {
			parts = append(parts, display.Count(k)+" "+many)
		}
	}
	part(counts[VerdictFixed], "ships a version outside the affected range", "ship a version outside the affected range")
	part(counts[VerdictNotAffected]+counts[VerdictNotShipped]+counts[VerdictNotUsed],
		"has it only where it does not count: not affected, not shipped or not used", "have it only where it does not count: not affected, not shipped or not used")
	part(counts[VerdictNotNamed], "ships no package its records name", "ship no package its records name")
	text := e.ID + " affects none of " + where(n) + ": " + strings.Join(parts, ", ")
	note, unsure := thirdPartyNote(e.ThirdParty, e.Header.Unit)
	if note == "" {
		return display.OK, text
	}
	if unsure {
		return display.Warning, text + "; but " + note
	}
	return display.OK, text + "; " + note
}

// thirdPartyNote qualifies an all-clear for places with third-party RPMs:
// only what vsec found inside them is checked. unsure is set when it found
// nothing inside one, or did not read it.
func thirdPartyNote(rpms []ThirdPartyRPM, unit string) (note string, unsure bool) {
	if len(rpms) == 0 {
		return "", false
	}
	names := map[string]bool{}
	places := map[string]bool{}
	for _, t := range rpms {
		names[t.Name] = true
		places[t.Location] = true
		unsure = unsure || t.Unsure()
	}
	list := slices.Sorted(maps.Keys(names))
	if len(list) > maxRPMNames {
		list = append(list[:maxRPMNames], display.Plural(len(names)-maxRPMNames, "others"))
		list[len(list)-2] += " and " + list[len(list)-1]
		list = list[:len(list)-1]
	}
	what := "the third-party RPM " + list[0]
	if len(names) > 1 {
		what = "the third-party RPMs " + strings.Join(list, ", ")
	}
	in := " in " + placesText(len(places), unit)
	if unsure {
		return what + in + " may hold software vsec did not find or read", true
	}
	return "only the software vsec found inside " + what + in + " is checked", false
}

// maxRPMNames is how many third-party RPMs a result line names, and
// maxRPMGroups how many the terminal describes; it names the rest.
const (
	maxRPMNames  = 4
	maxRPMGroups = 10
)

// thirdPartyGroup is the RPMs of one name, version and contents, and the
// places that have them.
type thirdPartyGroup struct {
	rpm    ThirdPartyRPM
	places []string
}

func groupThirdParty(rpms []ThirdPartyRPM) []thirdPartyGroup {
	var out []thirdPartyGroup
	at := map[string]int{}
	for _, t := range rpms {
		k := t.Name + "\x00" + t.Version + "\x00" + t.Built() + "\x00" + t.Inside()
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, thirdPartyGroup{rpm: t})
		}
		if !slices.Contains(out[i].places, t.Location) {
			out[i].places = append(out[i].places, t.Location)
		}
	}
	for i := range out {
		slices.Sort(out[i].places)
	}
	return out
}

// placesText counts places in the unit of the scan, such as "24 images".
func placesText(n int, unit string) string {
	if unit == "" {
		unit = "places"
	}
	return display.Plural(n, unit)
}

func statusNote(status string) string {
	switch status {
	case findings.StatusAnalyzing:
		return " (NVD is still analysing it)"
	case findings.StatusRejected:
		return " (its CVE was rejected)"
	case findings.StatusDisputed:
		return " (its CVE is disputed)"
	}
	return ""
}

// answerGroup is the answers that print as one entry: the same verdict,
// package versions of one source package and evidence, in several places.
type answerGroup struct {
	verdict  string
	packages []string
	version  string
	lines    []string
	places   []string
}

// groupAnswers groups the answers of the same verdict, version and evidence
// across places and across the binary packages of one source package.
func groupAnswers(answers []Answer) []*answerGroup {
	var out []*answerGroup
	at := map[string]*answerGroup{}
	for _, a := range answers {
		lines := evidence(a)
		k := a.Verdict + "\x00" + a.Ecosystem + "\x00" + cmp.Or(a.Source, a.Package) + "\x00" + a.Version + "\x00" + strings.Join(lines, "\n")
		g := at[k]
		if g == nil {
			g = &answerGroup{verdict: a.Verdict, version: displayVersion(a.Version), lines: lines}
			at[k] = g
			out = append(out, g)
		}
		if !slices.Contains(g.packages, a.Package) {
			g.packages = append(g.packages, a.Package)
		}
		if !slices.Contains(g.places, a.Location) {
			g.places = append(g.places, a.Location)
		}
	}
	for _, g := range out {
		slices.Sort(g.packages)
		slices.Sort(g.places)
	}
	return out
}

// evidence writes what decided an answer, one line each: the finding's
// status, the rules that set a match aside, and the records.
func evidence(a Answer) []string {
	var lines []string
	if f := a.Finding; f != nil {
		line := a.Why[0]
		if f.Advisory != "" {
			line += " · " + f.Advisory
		}
		lines = append(lines, line)
		// The records whose range holds the version say why it was reported.
		for _, r := range a.Records[:a.Checks] {
			if r.Affected {
				lines = appendNew(lines, recordText(r, false))
			}
			if r.FixOutlook != "" {
				lines = appendNew(lines, r.FixOutlook)
			}
		}
		return lines
	}
	lines = append(lines, a.Why...)
	for i, r := range a.Records {
		lines = appendNew(lines, recordText(r, i >= a.Checks))
		if r.FixOutlook != "" {
			lines = appendNew(lines, r.FixOutlook)
		}
	}
	return lines
}

// appendNew appends s to list unless list has it: a package's records can
// say the same, as Grype finds one Go entry by each package path.
func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// recordText writes one record: its source, the affected range, the fix and
// the advisory. A record that only cross-checks says whether it agrees.
func recordText(r findings.Record, check bool) string {
	if check {
		if r.Affected {
			return "Grype's copy of " + r.Source + "'s data says this version is affected (" + displayRange(r.Range) + "); vsec's own Fedora data decides"
		}
		return "Grype's copy of " + r.Source + "'s data agrees"
	}
	text := r.Source + ": "
	switch {
	case r.Note != "":
		text += r.Note
	case r.Range != "":
		text += "affected " + displayRange(r.Range)
	default:
		text += "names it"
	}
	if r.FixedIn != "" && r.Note == "" {
		text += " · fixed in " + displayVersion(r.FixedIn)
	}
	if r.Advisory != "" {
		text += " · " + r.Advisory
	}
	if !r.FixDate.IsZero() {
		text += " · released " + r.FixDate.UTC().Format(time.DateOnly)
	}
	return text
}

// displayRange writes a record's range with RPM versions as the report
// writes them, without an epoch of 0.
func displayRange(r string) string {
	return strings.ReplaceAll(r, " 0:", " ")
}

// verdictTitles name the sections of vsec explain's table.
var verdictTitles = map[string]string{
	VerdictOpen:        "Open",
	VerdictSetAside:    "In the affected range, set aside by a rule",
	VerdictUndecided:   "Cannot tell",
	VerdictNotAffected: "Not affected",
	VerdictNotShipped:  "Not shipped",
	VerdictNotUsed:     "Not used",
	VerdictFixed:       "Outside the affected range",
}

// maxPlaces is how many places an entry of a section that does not count
// lists; the TSV lists all.
const maxPlaces = 8

// ExplainTerminal prints an explanation: the vulnerability and what was
// scanned, a section per verdict with the evidence and the places, the
// places no record names, what the data names elsewhere, and the result
// line. Lines longer than width columns are cut.
func ExplainTerminal(w io.Writer, color bool, width int, e Explanation) error {
	e = cleanExplanation(e)
	p := painter(color)
	var b strings.Builder
	head := "\n  " + p.paint(ansiBold, p.link(pageURL(e.ID, e.Details), e.ID))
	if e.Severity != findings.Unknown {
		head += " · " + p.paint(severityColor(e.Severity), e.Severity.String())
		if e.RatedBy != "" {
			head += p.paint(ansiDim, " ("+e.RatedBy+")")
		}
	}
	if d := firstSentence(e.Details.Description); d != "" {
		head += p.paint(ansiDim, " · "+d)
	}
	b.WriteString(head + "\n")
	if others := otherIDs(e); others != "" || e.Status != "" {
		line := ""
		if others != "" {
			line = "also " + others
		}
		if t := strings.TrimSpace(strings.Trim(statusNote(e.Status), " ()")); t != "" {
			line = strings.TrimPrefix(line+" · "+t, " · ")
		}
		b.WriteString(p.paint(ansiDim, "  "+line) + "\n")
	}
	line := "  " + e.Header.Title
	if len(e.Header.Details) > 0 {
		line += p.paint(ansiDim, " · "+strings.Join(e.Header.Details, " · "))
	}
	b.WriteString(line + "\n")
	groups := groupAnswers(e.Answers)
	for _, v := range []string{VerdictOpen, VerdictSetAside, VerdictUndecided, VerdictNotAffected, VerdictNotShipped, VerdictNotUsed, VerdictFixed} {
		var section []*answerGroup
		places := map[string]bool{}
		for _, g := range groups {
			if g.verdict == v {
				section = append(section, g)
				for _, pl := range g.places {
					places[pl] = true
				}
			}
		}
		if len(section) == 0 {
			continue
		}
		title := p.paint(ansiBold, verdictTitles[v])
		if v == VerdictOpen || v == VerdictSetAside || v == VerdictUndecided {
			title = p.paint(ansiYellow, verdictTitles[v])
		}
		b.WriteString("\n  " + title + p.paint(ansiDim, " · "+placesText(len(places), e.Header.Unit)) + "\n")
		for _, g := range section {
			name := strings.Join(g.packages, ", ") + " " + g.version
			b.WriteString("    " + name + "\n")
			for _, l := range g.lines {
				b.WriteString("      " + l + "\n")
			}
			writeWrapped(&b, p, placeList(g.places, v == VerdictOpen || v == VerdictSetAside || v == VerdictUndecided, e.Header.Unit), width)
		}
	}
	if len(e.Clear) > 0 && (len(e.Answers) > 0 || len(e.Named) > 0) {
		b.WriteString("\n  " + p.paint(ansiBold, "No package its records name") + p.paint(ansiDim, " · "+placesText(len(e.Clear), e.Header.Unit)) + "\n")
		writeWrapped(&b, p, placeList(e.Clear, false, e.Header.Unit), width)
	}
	if groups := groupThirdParty(e.ThirdParty); len(groups) > 0 {
		places := map[string]bool{}
		for _, t := range e.ThirdParty {
			places[t.Location] = true
		}
		b.WriteString("\n  " + p.paint(ansiBold, "Third-party RPMs") + p.paint(ansiDim, " · "+placesText(len(places), e.Header.Unit)+" · no distribution's data names them") + "\n")
		for i, g := range groups {
			if i == maxRPMGroups {
				var rest []string
				for _, g := range groups[i:] {
					rest = append(rest, g.rpm.Name+" "+g.rpm.Version)
				}
				b.WriteString("    and " + display.Plural(len(rest), "others") + "\n")
				writeWrapped(&b, p, strings.Join(rest, ", "), width)
				break
			}
			b.WriteString("    " + g.rpm.Name + " " + g.rpm.Version + p.paint(ansiDim, " ("+g.rpm.Built()+")") + "\n")
			writeWrapped(&b, p, g.rpm.Inside(), width)
			writeWrapped(&b, p, placeList(g.places, false, e.Header.Unit), width)
		}
	}
	if lines := namedLines(e.Named); len(lines) > 0 {
		b.WriteString("\n  " + p.paint(ansiBold, "What the data names") + "\n")
		nameW := 0
		for _, l := range lines {
			nameW = max(nameW, utf8.RuneCountInString(l[0]))
		}
		for _, l := range lines {
			b.WriteString("    " + pad(l[0], min(nameW, 32)) + "  " + l[1] + "\n")
		}
	}
	mark, text := ExplainResult(e)
	code := ansiBold + ansiGreen
	if mark != display.OK {
		code = ansiYellow
	}
	b.WriteString("\n" + p.paint(code, "  "+string(mark)+" "+text) + "\n")
	out := b.String()
	if width > 0 {
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			lines[i] = clip(l, width)
		}
		out = strings.Join(lines, "\n")
	}
	if _, err := io.WriteString(w, out); err != nil {
		return fmt.Errorf("write explanation: %w", err)
	}
	return nil
}

// reportedPrefixes are the ids customers' scanners report: CVE, GitHub,
// Go and PyPI ids.
var reportedPrefixes = []string{"CVE-", "GHSA-", "GO-", "PYSEC-"}

// otherIDs writes the vulnerability's ids other than the one asked about:
// those scanners report by name, the advisories of distributions and image
// vendors by their number.
func otherIDs(e Explanation) string {
	var named []string
	rest := 0
	for _, id := range e.IDs {
		switch {
		case id == e.ID:
		case slices.ContainsFunc(reportedPrefixes, func(p string) bool { return strings.HasPrefix(id, p) }):
			named = append(named, id)
		default:
			rest++
		}
	}
	text := strings.Join(named, ", ")
	if rest > 0 {
		text = strings.TrimPrefix(text+" and "+display.Plural(rest, "advisories of distributions and image vendors"), " and ")
	}
	return text
}

// firstSentence returns the first sentence of a description, on one line.
func firstSentence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i+1]
	}
	return s
}

// writeWrapped writes a list of places dimmed, indented, and wrapped after
// a comma to fit width columns, so that no place is cut off.
func writeWrapped(b *strings.Builder, p painter, text string, width int) {
	const indent = "      "
	if width <= 0 {
		b.WriteString(p.paint(ansiDim, indent+text) + "\n")
		return
	}
	line := indent
	for i, part := range strings.SplitAfter(text, ", ") {
		if i > 0 && utf8.RuneCountInString(line+strings.TrimRight(part, " ")) > width {
			b.WriteString(p.paint(ansiDim, strings.TrimRight(line, " ")) + "\n")
			line = indent + "   "
		}
		line += part
	}
	b.WriteString(p.paint(ansiDim, line) + "\n")
}

// placeList lists places: all of them where the vulnerability counts,
// otherwise the first few and how many more.
func placeList(places []string, all bool, unit string) string {
	if all || len(places) <= maxPlaces {
		return "in " + strings.Join(places, ", ")
	}
	return "in " + strings.Join(places[:maxPlaces], ", ") + " and " + placesText(len(places)-maxPlaces, "other "+cmp.Or(unit, "places"))
}

// maxNamed is how many packages the summary of what the data names lists.
const maxNamed = 10

// namedLines summarizes what the data names, whatever the places hold: one
// line per package, with the sources that name it and, for a language
// package or a CPE, the range, which customers' scanners compare. CPEs and
// language packages come first, the upstream names, then the packages most
// sources name, up to maxNamed.
func namedLines(named []findings.Record) [][2]string {
	type entry struct {
		sources map[string][]string
		ranges  map[string][]string // source → ranges, for a language package or CPE
		rank    int                 // 0 for a CPE, 1 for a language package, 2 for a distribution's
	}
	entries := map[string]*entry{}
	var order []string
	for _, r := range named {
		name := r.Package
		if r.Ecosystem == "cpe" {
			name += " (CPE)"
		}
		e := entries[name]
		if e == nil {
			e = &entry{sources: map[string][]string{}, ranges: map[string][]string{}, rank: 2}
			entries[name] = e
			order = append(order, name)
		}
		switch {
		case r.Ecosystem == "cpe":
			e.rank = 0
		case !distroSource(r):
			e.rank = min(e.rank, 1)
		}
		base, release := splitSource(r.Source)
		if !slices.Contains(e.sources[base], release) {
			e.sources[base] = append(e.sources[base], release)
		}
		if r.Range != "" && !distroSource(r) && !slices.Contains(e.ranges[r.Source], r.Range) {
			e.ranges[r.Source] = append(e.ranges[r.Source], r.Range)
		}
	}
	slices.SortFunc(order, func(a, b string) int {
		return cmp.Or(entries[a].rank-entries[b].rank, len(entries[b].sources)-len(entries[a].sources), strings.Compare(a, b))
	})
	more := 0
	if len(order) > maxNamed {
		more, order = len(order)-maxNamed, order[:maxNamed]
	}
	var out [][2]string
	for _, name := range order {
		e := entries[name]
		var parts []string
		bases := make([]string, 0, len(e.sources))
		for b := range e.sources {
			bases = append(bases, b)
		}
		slices.Sort(bases)
		for _, b := range bases {
			parts = append(parts, strings.TrimSpace(b+" "+releasesText(e.sources[b])))
		}
		text := strings.Join(parts, ", ")
		if len(e.ranges) > 0 {
			var rs []string
			for _, src := range slices.Sorted(maps.Keys(e.ranges)) {
				rs = append(rs, src+": "+strings.Join(e.ranges[src], " || "))
			}
			text = strings.Join(rs, " · ")
		}
		out = append(out, [2]string{name, text})
	}
	if more > 0 {
		out = append(out, [2]string{"", "and " + display.Plural(more, "other packages")})
	}
	return out
}

// distroSource reports whether a record is a distribution's, whose range is
// that of one release's builds.
func distroSource(r findings.Record) bool {
	return r.Ecosystem != "cpe" && !slices.Contains([]string{inventory.Python, inventory.NPM, inventory.Go, inventory.GoStdlib, "go-module", "java-archive", "gem", "rust-crate", "php-composer", "dotnet"}, r.Ecosystem)
}

// splitSource splits a source into its name and release: "Debian 12" into
// "Debian" and "12", "Fedora 44 updates" into "Fedora updates" and "44".
func splitSource(s string) (string, string) {
	fields := strings.Fields(s)
	for i, f := range fields {
		if f != "" && f[0] >= '0' && f[0] <= '9' {
			return strings.Join(append(slices.Clone(fields[:i]), fields[i+1:]...), " "), f
		}
	}
	return s, ""
}

// releasesText writes the releases of one source by their major versions,
// in order: "6, 7, 8, 9, 10".
func releasesText(releases []string) string {
	var majors []string
	for _, r := range releases {
		if r == "" {
			continue
		}
		major, _, _ := strings.Cut(r, ".")
		if !slices.Contains(majors, major) {
			majors = append(majors, major)
		}
	}
	slices.SortFunc(majors, func(a, b string) int {
		x, errA := strconv.Atoi(a)
		y, errB := strconv.Atoi(b)
		if errA == nil && errB == nil {
			return x - y
		}
		return strings.Compare(a, b)
	})
	return strings.Join(majors, ", ")
}

// ExplainTSVHeader names the columns of vsec explain's TSV output.
var ExplainTSVHeader = []string{"vulnerability", "location", "verdict", "ecosystem", "package", "version", "why", "source", "range", "fixed_in", "advisory", "url"}

// ExplainTSV writes one row per answer, and one per place whose packages no
// record names.
func ExplainTSV(w io.Writer, e Explanation) error {
	var b strings.Builder
	b.WriteString(strings.Join(ExplainTSVHeader, "\t") + "\n")
	row := func(fields ...string) {
		for i := range fields {
			fields[i] = clean(fields[i])
		}
		b.WriteString(strings.Join(fields, "\t") + "\n")
	}
	for _, a := range e.Answers {
		var source, rng, fixed, advisory string
		if a.Checks > 0 {
			r := a.Records[0]
			source, rng, fixed, advisory = r.Source, r.Range, r.FixedIn, r.Advisory
		}
		if f := a.Finding; f != nil {
			fixed, advisory = cmp.Or(f.FixedIn, fixed), cmp.Or(f.Advisory, advisory)
		}
		row(e.ID, a.Location, a.Verdict, a.Ecosystem, a.Package, a.Version, strings.Join(a.Why, "; "), source, rng, fixed, advisory, pageURL(e.ID, e.Details))
	}
	for _, p := range e.Clear {
		row(e.ID, p, VerdictNotNamed, "", "", "", "", "", "", "", "", pageURL(e.ID, e.Details))
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write explanation: %w", err)
	}
	return nil
}

// cleanExplanation returns a copy of e whose text is cleaned for printing.
func cleanExplanation(e Explanation) Explanation {
	e.Header = cleanHeader(e.Header)
	e.ID, e.IDs, e.Clear = clean(e.ID), cleanAll(e.IDs), cleanAll(e.Clear)
	e.Details.Description = clean(e.Details.Description)
	answers := make([]Answer, len(e.Answers))
	for i, a := range e.Answers {
		a.Location, a.Ecosystem, a.Package, a.Version, a.Source = clean(a.Location), clean(a.Ecosystem), clean(a.Package), clean(a.Version), clean(a.Source)
		a.Why = cleanAll(a.Why)
		if a.Finding != nil {
			f := cleanFindings([]findings.Finding{*a.Finding})[0]
			a.Finding = &f
		}
		a.Records = cleanRecords(a.Records)
		answers[i] = a
	}
	e.Answers = answers
	e.Named = cleanRecords(e.Named)
	e.ThirdParty = cleanThirdParty(e.ThirdParty)
	return e
}

func cleanRecords(rs []findings.Record) []findings.Record {
	out := make([]findings.Record, len(rs))
	for i, r := range rs {
		r.Finding = cleanFindings([]findings.Finding{r.Finding})[0]
		r.Source, r.Range, r.Note = clean(r.Source), clean(r.Range), clean(r.Note)
		out[i] = r
	}
	return out
}
