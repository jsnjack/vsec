package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// A comparison matches a vulnerability by its package and id whatever the
// version: an upgrade that fixes it is fixed, one that still has it leaves it
// open with both versions, and a package that is gone or not shipped says
// so. New and still open add up to B's open vulnerabilities, as the report
// counts them.
func TestCompare(t *testing.T) {
	open := func(loc, eco, pkg, version, id string, sev findings.Severity) findings.Finding {
		return findings.Finding{Location: loc, Ecosystem: eco, Package: pkg, Version: version, ID: id, Severity: sev, Shipped: true}
	}
	a := []findings.Finding{
		open("web", "python", "aiohttp", "3.14.3", "CVE-2026-1", findings.High),
		open("web", "python", "requests", "2.0.0", "CVE-2026-2", findings.Medium),
		open("web", "npm", "glob", "13.0.5", "CVE-2026-3", findings.Medium),
		open("web", "npm", "ws", "8.0.0", "GHSA-w", findings.Low),
	}
	b := []findings.Finding{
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
	va, vb := Versions{}, Versions{}
	vb.Add([]inventory.Package{{Ecosystem: "python", Name: "aiohttp", Version: "3.14.4"}})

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
