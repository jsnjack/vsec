// Package report prints findings: grouped by severity on a terminal, as
// tab-separated rows for CI and pipes, and as a Markdown summary for CI pages.
package report

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jsnjack/secscan/internal/findings"
)

// Header describes what the findings belong to.
type Header struct {
	Title   string   // product and release, directory, or image
	Details []string // commit, image count, snapshot, saved or not
	Unit    string   // what locations are, such as "locations"; "" leaves the count out
	Notes   []string // failures and warnings, listed in the CI summary
}

// Counts summarises a list of findings.
type Counts struct {
	Open       int // shipped and possibly reached
	BySeverity map[findings.Severity]int
	NotShipped int
	NotPresent int // Go code not present
	Locations  int // locations with open findings
	KEV        int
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
		}
	}
	c.Locations = len(locations)
	return c
}

// row is one printed line: a package version and a vulnerability, or for RPMs all
// the ids of one Fedora update, across every location it was found in.
type row struct {
	severity  findings.Severity
	pkg       string
	version   string
	id        string
	others    int
	fix       string
	ecosystem string
	advisory  string
	locations []string
	open      bool
	kev       bool
}

func rows(list []findings.Finding) []row {
	index := map[string]int{}
	ids := map[int]map[string]bool{}
	locs := map[int]map[string]bool{}
	var out []row
	for _, f := range list {
		group := f.ID
		if f.Advisory != "" && f.Ecosystem == "rpm" {
			group = f.Advisory
		}
		key := f.Ecosystem + "\x00" + f.Package + "\x00" + f.Version + "\x00" + group
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			ids[i], locs[i] = map[string]bool{}, map[string]bool{}
			out = append(out, row{
				severity: f.Severity, pkg: f.Package, version: f.Version, id: f.ID, fix: fixText(f),
				ecosystem: f.Ecosystem, advisory: f.Advisory,
			})
		}
		r := &out[i]
		ids[i][f.ID] = true
		locs[i][f.Location] = true
		r.severity = max(r.severity, f.Severity)
		r.open = r.open || f.Open()
		r.kev = r.kev || f.KEV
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
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].severity != out[j].severity {
			return out[i].severity > out[j].severity
		}
		if out[i].open != out[j].open {
			return out[i].open
		}
		if out[i].pkg != out[j].pkg {
			return out[i].pkg < out[j].pkg
		}
		return out[i].id < out[j].id
	})
	return out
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
		return "not present"
	case f.FixedIn != "" && f.FixState != findings.FixWontFix:
		return "→ " + f.FixedIn
	case f.FixState == findings.FixWontFix:
		return "won't fix"
	case f.FixState == findings.FixNone:
		return "no fix yet"
	default:
		return "fix unknown"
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

type painter bool

func (p painter) paint(code, s string) string {
	if !p || s == "" {
		return s
	}
	return code + s + ansiReset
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

// Terminal prints the findings grouped by severity, in grm's style, with the
// result line last.
func Terminal(w io.Writer, color bool, h Header, list []findings.Finding) error {
	p := painter(color)
	var b strings.Builder
	b.WriteString("\n  " + p.paint(ansiBold, h.Title))
	if len(h.Details) > 0 {
		b.WriteString(p.paint(ansiDim, " · "+strings.Join(h.Details, " · ")))
	}
	b.WriteString("\n")
	rs := rows(list)
	pkgW, idW, fixW := 0, 0, 0
	for _, r := range rs {
		pkgW = max(pkgW, utf8.RuneCountInString(r.pkg+" "+r.version))
		idW = max(idW, utf8.RuneCountInString(idText(r)))
		fixW = max(fixW, utf8.RuneCountInString(r.fix))
	}
	pkgW, idW, fixW = min(pkgW, 44), min(idW, 30), min(fixW, 24)
	sections := map[findings.Severity][]row{}
	for _, r := range rs {
		sections[r.severity] = append(sections[r.severity], r)
	}
	for s := findings.Critical; s >= findings.Unknown; s-- {
		group := sections[s]
		if len(group) == 0 {
			continue
		}
		b.WriteString("\n  " + p.paint(severityColor(s), s.String()) + " " + strconv.Itoa(len(group)) + "\n")
		for _, r := range group {
			line := "    " + pad(r.pkg+" "+r.version, pkgW) + "  " + pad(idText(r), idW) + "  " + pad(r.fix, fixW) + "  " + where(r)
			if !r.open {
				line = p.paint(ansiDim, line)
			}
			b.WriteString(line + "\n")
		}
	}
	b.WriteString("\n" + resultLine(p, h, Count(list)) + "\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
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

func where(r row) string {
	parts := []string{r.ecosystem}
	if r.advisory != "" && r.ecosystem == "rpm" {
		parts = append(parts, r.advisory)
	}
	switch {
	case len(r.locations) > 2:
		parts = append(parts, strconv.Itoa(len(r.locations))+" locations")
	default:
		parts = append(parts, strings.Join(r.locations, ", "))
	}
	return strings.Join(parts, " · ")
}

func resultLine(p painter, h Header, c Counts) string {
	text := fmt.Sprintf("%d open findings", c.Open)
	if c.Open == 1 {
		text = "1 open finding"
	}
	if h.Unit != "" && c.Open > 0 {
		unit := h.Unit
		if c.Locations == 1 {
			unit = strings.TrimSuffix(unit, "s")
		}
		text += fmt.Sprintf(" in %d %s", c.Locations, unit)
	}
	var extra []string
	if c.KEV > 0 {
		extra = append(extra, fmt.Sprintf("%d known exploited", c.KEV))
	}
	if c.NotShipped > 0 {
		extra = append(extra, fmt.Sprintf("%d not shipped", c.NotShipped))
	}
	if c.NotPresent > 0 {
		extra = append(extra, fmt.Sprintf("%d not affected (Go code not present)", c.NotPresent))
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
		s = string(r[:n-1]) + "…"
	}
	return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
}

// TSVHeader names the columns of TSV output.
var TSVHeader = []string{"severity", "id", "aliases", "ecosystem", "package", "version", "fixed_in", "fix_state", "advisory", "reachability", "shipped", "open", "kev", "epss", "data", "matchers", "location", "paths", "inventory"}

// TSV prints one tab-separated row per finding, with a header row, for CI logs
// and pipes. Lists are comma-separated; fields never contain tabs or newlines.
func TSV(w io.Writer, list []findings.Finding) error {
	var b strings.Builder
	b.WriteString(strings.Join(TSVHeader, "\t") + "\n")
	for _, f := range list {
		fields := []string{
			strings.ToLower(f.Severity.String()), f.ID, strings.Join(f.Aliases, ","), f.Ecosystem, f.Package, f.Version,
			f.FixedIn, fixState(f), f.Advisory, reach(f), strconv.FormatBool(f.Shipped), strconv.FormatBool(f.Open()),
			strconv.FormatBool(f.KEV), strconv.FormatFloat(f.EPSS, 'f', -1, 64), f.Data, strings.Join(f.Matchers, ","), f.Location, strings.Join(f.Paths, ","), f.Inventory,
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
			fmt.Fprintf(&b, "| %s | %d |\n", s, n)
		}
	}
	fmt.Fprintf(&b, "| **Total** | **%d** |\n\n", c.Open)
	if len(h.Notes) > 0 {
		for _, n := range h.Notes {
			b.WriteString("- ⚠️ " + mdEscape(n) + "\n")
		}
		b.WriteString("\n")
	}
	if c.NotShipped > 0 || c.NotPresent > 0 {
		fmt.Fprintf(&b, "Not counted: %d not shipped, %d with Go code not present.\n\n", c.NotShipped, c.NotPresent)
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
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.severity, mdEscape(r.pkg+" "+r.version), mdEscape(idText(r)), mdEscape(r.fix), mdEscape(where(r)))
		}
		b.WriteString("\n</details>\n")
	}
	b.WriteString("\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write summary: %w", err)
	}
	return nil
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
