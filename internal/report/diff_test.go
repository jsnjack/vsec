package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// A comparison matches a vulnerability by its package and id whatever the
// version: an upgrade that fixes it is fixed, one that still has it leaves it
// open with both versions, and a package that is gone or not shipped says
// so. New and still open add up to B's open vulnerabilities, as the report
// counts them.
func TestCompare(t *testing.T) {
	a, b, va, vb := diffFixture()
	changes := Compare(a, b, va, vb)
	got := map[string]Change{}
	for _, c := range changes {
		got[c.Kind+" "+c.Package] = c
	}
	for key, want := range map[string]string{
		"fixed aiohttp":  "3.14.3 → 3.14.4",
		"fixed requests": "2.0.0 → none",
		"fixed ws":       "8.0.0 → same",
		"open glob":      "13.0.5 → 13.0.6",
		"new left-pad":   "none → 1.0.0",
		"open curl":      "8.18.0-14.fc44 → same",
	} {
		c, ok := got[key]
		if !ok {
			t.Errorf("no %q in %+v", key, changes)
			continue
		}
		if v := c.versions(); v != want {
			t.Errorf("%s: versions %q, want %q", key, v, want)
		}
	}
	if n := got["fixed ws"].Note; n != "not shipped in B" {
		t.Errorf("ws note %q", n)
	}
	if n := got["fixed requests"].Note; n != "no such package in B" {
		t.Errorf("requests note %q", n)
	}
	if n := got["new left-pad"].Note; n != "no such package in A" {
		t.Errorf("left-pad note %q", n)
	}
	d := Diff{A: Header{Title: "shop v1"}, B: Header{Title: "shop v2"}, Matched: "matched today", Changes: changes}
	fixed, added, still := d.Count()
	if fixed != 3 || added != 1 || still != 2 {
		t.Errorf("counted %d fixed, %d new, %d still open; want 3, 1, 2", fixed, added, still)
	}
	if bOpen := Count(b).Open; added+still != bOpen {
		t.Errorf("new and still open add up to %d, B has %d open", added+still, bOpen)
	}
	if changes[0].Kind != ChangeFixed || changes[0].Package != "aiohttp" {
		t.Errorf("first change %+v: want the fixed high one", changes[0])
	}

	var out bytes.Buffer
	if err := DiffTerminal(&out, false, 0, d); err != nil {
		t.Fatal(err)
	}
	// A new vulnerability makes the result line a warning.
	for _, want := range []string{"Diff · both matched today", "Fixed in B 3", "New in B 1", "Still open 2", "! 3 fixed · 1 new · 2 still open"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("terminal output lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := DiffTSV(&out, d); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1+len(changes) || !strings.HasPrefix(lines[1], "fixed\thigh\tCVE-2026-1\t0\tpython\taiohttp\t3.14.3\t3.14.4\t") {
		t.Errorf("TSV:\n%s", out.String())
	}
}

// A source RPM file names the source package the report groups by.
func TestSourceName(t *testing.T) {
	for in, want := range map[string]string{
		"curl-8.18.0-6.fc44.src.rpm":            "curl",
		"python-requests-2.32.3-4.fc44.src.rpm": "python-requests",
		"curl.rpm":                              "",
		"":                                      "",
	} {
		if got := sourceName(in); got != want {
			t.Errorf("sourceName(%q) = %q, want %q", in, got, want)
		}
	}
}

// diffFixture gives two scans of a shop: B upgraded aiohttp, dropped
// requests, stopped shipping ws, still has glob in a newer version and curl,
// and added left-pad.
func diffFixture() (a, b []findings.Finding, va, vb Versions) {
	open := func(loc, eco, pkg, version, id string, sev findings.Severity) findings.Finding {
		return findings.Finding{Location: loc, Ecosystem: eco, Package: pkg, Version: version, ID: id, Severity: sev, Shipped: true}
	}
	a = []findings.Finding{
		open("web", "python", "aiohttp", "3.14.3", "CVE-2026-1", findings.High),
		open("web", "python", "requests", "2.0.0", "CVE-2026-2", findings.Medium),
		open("web", "npm", "glob", "13.0.5", "CVE-2026-3", findings.Medium),
		open("web", "npm", "ws", "8.0.0", "GHSA-w", findings.Low),
	}
	b = []findings.Finding{
		open("web", "npm", "glob", "13.0.6", "CVE-2026-3", findings.Medium),
		open("api", "npm", "glob", "13.0.6", "CVE-2026-3", findings.Medium),
		open("web", "npm", "left-pad", "1.0.0", "CVE-2026-4", findings.Critical),
	}
	notShipped := open("web", "npm", "ws", "8.0.0", "GHSA-w", findings.Low)
	notShipped.Shipped = false
	b = append(b, notShipped)
	// Both sides have curl and libcurl of source package curl, open for one
	// advisory: one vulnerability, still open.
	for _, side := range []*[]findings.Finding{&a, &b} {
		for _, pkg := range []string{"curl", "libcurl"} {
			f := open("web", "rpm", pkg, "8.18.0-14.fc44", "CVE-2026-5", findings.High)
			f.SourcePackage, f.Advisory = "curl", "FEDORA-2026-1"
			*side = append(*side, f)
		}
	}
	va, vb = Versions{}, Versions{}
	vb.Add([]inventory.Package{{Ecosystem: "python", Name: "aiohttp", Version: "3.14.4"}})

	return a, b, va, vb
}

// The diff page holds the comparison's rows, each with its change and
// versions: A's row for a fixed vulnerability, B's for the others, so a
// fixed row names A's location and version. Both sides' places are listed.
func TestDiffHTML(t *testing.T) {
	a, b, va, vb := diffFixture()
	d := Diff{A: Header{Title: "shop v1", Details: []string{"SBOM from the archive"}, Roots: []Root{{Location: "web", Read: "shop:v1"}}},
		B: Header{Title: "shop v2", Roots: []Root{{Location: "web", Read: "shop:v2"}}}, Matched: "matched today", Changes: Compare(a, b, va, vb)}
	var buf bytes.Buffer
	if err := DiffHTML(&buf, d, a, b, Page{Generated: time.Unix(0, 0)}); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`const DATA = (.*);</script>`).FindStringSubmatch(buf.String())
	if m == nil {
		t.Fatal("no data in the page")
	}
	var p pageData
	if err := json.Unmarshal([]byte(m[1]), &p); err != nil {
		t.Fatal(err)
	}
	if p.Diff == nil || p.Diff.Fixed != 3 || p.Diff.New != 1 || p.Diff.Open != 2 || p.Diff.A.Title != "shop v1" || p.Diff.Matched != "matched today" {
		t.Fatalf("diff %+v", p.Diff)
	}
	if len(p.Rows) != len(d.Changes) {
		t.Fatalf("%d rows for %d changes", len(p.Rows), len(d.Changes))
	}
	got := map[string]pageRow{}
	for _, r := range p.Rows {
		got[r.Change+" "+r.Package] = r
	}
	for key, want := range map[string][2]string{
		"fixed aiohttp": {"3.14.3", "3.14.3 → 3.14.4"},
		"fixed ws":      {"8.0.0", "8.0.0 → same"},
		"open glob":     {"13.0.6", "13.0.5 → 13.0.6"},
		"new left-pad":  {"1.0.0", "none → 1.0.0"},
	} {
		r, ok := got[key]
		if !ok {
			t.Errorf("no row %q", key)
			continue
		}
		if r.Version != want[0] || r.Versions != want[1] || r.State != stateOpen {
			t.Errorf("%s: version %q, versions %q, state %q; want %q, %q, open", key, r.Version, r.Versions, r.State, want[0], want[1])
		}
	}
	if n := got["fixed ws"].Note; n != "not shipped in B" {
		t.Errorf("ws note %q", n)
	}
	if l := got["open glob"].Locations; !slices.Equal(l, []string{"api", "web"}) {
		t.Errorf("glob locations %v", l)
	}
	if len(p.Roots) != 2 || p.Roots[0].Read != "shop:v1" || p.Roots[1].Read != "shop:v2" {
		t.Errorf("roots %+v", p.Roots)
	}
	if !strings.Contains(buf.String(), "<title>shop v1 → shop v2 · vsec</title>") {
		t.Error("the title does not name both sides")
	}
}

// A vulnerability matches across scans by any id it shares: an RPM CVE that
// Fedora 43 and 44 fix in different updates, and a Go vulnerability that one
// side knows by its GO id and the other by a GHSA, which names the GO id as
// an alias or the golang/vulndb issue it was written from. Each is still
// open, not fixed and new, and new and still open still add up to B's open
// vulnerabilities.
func TestCompareSharedIDs(t *testing.T) {
	rpm := func(version, advisory string) findings.Finding {
		return findings.Finding{Location: "web", Ecosystem: "rpm", Package: "curl", SourcePackage: "curl", Version: version, ID: "CVE-2026-9",
			Advisory: advisory, Severity: findings.High, Shipped: true, FixedIn: "8.20.0-1", FixState: findings.FixAvailable}
	}
	goVuln := func(pkg, id string, aliases []string, report int) findings.Finding {
		return findings.Finding{Location: "web", Ecosystem: "go", Package: pkg, Version: "v1.0.0", ID: id, Aliases: aliases, GoReport: report,
			Severity: findings.Medium, Shipped: true}
	}
	a := []findings.Finding{
		rpm("8.15.0-1.fc43", "FEDORA-2026-a43"),
		goVuln("example.com/x", "GO-2026-5", nil, 0),
		goVuln("example.com/y", "GO-2026-6905", nil, 0),
	}
	b := []findings.Finding{
		rpm("8.18.0-1.fc44", "FEDORA-2026-b44"),
		goVuln("example.com/x", "GHSA-aaaa-bbbb-cccc", []string{"GO-2026-5"}, 0),
		goVuln("example.com/y", "GHSA-8r27-mm5g-38ww", nil, 6905),
	}
	changes := Compare(a, b, Versions{}, Versions{})
	fixed, added, still := Diff{Changes: changes}.Count()
	if fixed != 0 || added != 0 || still != 3 {
		t.Errorf("counted %d fixed, %d new, %d still open; want 3 still open: %+v", fixed, added, still, changes)
	}
	if bOpen := Count(b).Open; added+still != bOpen {
		t.Errorf("new and still open add up to %d, B has %d open", added+still, bOpen)
	}
	for _, c := range changes {
		if c.Package == "curl" && c.versions() != "8.15.0-1.fc43 → 8.18.0-1.fc44" {
			t.Errorf("curl versions %q", c.versions())
		}
	}
	// The same advisory id alone does not make two CVEs one vulnerability.
	other := rpm("8.18.0-1.fc44", "FEDORA-2026-a43")
	other.ID = "CVE-2026-10"
	if got := Compare(a[:1], []findings.Finding{other}, Versions{}, Versions{}); len(got) != 2 || got[0].Kind != ChangeFixed || got[1].Kind != ChangeNew {
		t.Errorf("two CVEs of one advisory id: %+v; want one fixed and one new", got)
	}
}

// A comparison's CI summary leads with what B added, the rows a review
// needs, then what it fixed, with what is still open folded away, and
// appends to the summary files of the job.
func TestDiffMarkdown(t *testing.T) {
	a, b, va, vb := diffFixture()
	d := Diff{A: Header{Title: "github.com/acme/shop@0123456", Details: []string{"merge base of B and main"}}, B: Header{Title: "~/shop", Details: []string{"branch feature"}, Notes: []string{"B: image api: 401 unauthorized"}},
		Matched: "matched against the data of 2026-12-18 09:00 UTC", Changes: Compare(a, b, va, vb)}
	var out bytes.Buffer
	if err := DiffMarkdown(&out, d); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"### vsec diff: github.com/acme/shop@0123456 → ~/shop",
		"**A** github.com/acme/shop@0123456 · merge base of B and main",
		"**New in B: 1** · fixed in B: 3 · still open: 2",
		"- ⚠️ B: image api: 401 unauthorized",
		"<details open><summary>New in B: 1</summary>",
		"| none → 1.0.0 |",
		"<details open><summary>Fixed in B: 3</summary>",
		"<details><summary>Still open: 2</summary>",
		"](https://",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q:\n%s", want, got)
		}
	}
	if strings.Index(got, "New in B: 1</summary>") > strings.Index(got, "Fixed in B: 3</summary>") {
		t.Errorf("new rows after fixed ones:\n%s", got)
	}

	path := t.TempDir() + "/summary.md"
	t.Setenv("WAKE_SUMMARY", path)
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	for range 2 {
		if err := AppendDiffSummary(d); err != nil {
			t.Fatal(err)
		}
	}
	data, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(data, "### vsec diff:"); n != 2 {
		t.Errorf("%d summaries, want 2 appended", n)
	}
}
