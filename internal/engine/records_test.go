package engine

import (
	"context"
	"slices"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// A record names its source as people know it, and its range without
// Grype's format.
func TestRecordFields(t *testing.T) {
	sources := map[string]string{
		"debian:distro:debian:12": "Debian 12",
		"github:language:python":  "GitHub",
		"nvd:cpe":                 "NVD",
	}
	for ns, want := range sources {
		if got := sourceOf(ns); got != want {
			t.Errorf("sourceOf(%q) = %q, want %q", ns, got, want)
		}
	}
	c, err := version.GetConstraint("< 8.18.0-16.fc44", version.RpmFormat)
	if err != nil {
		t.Fatal(err)
	}
	if got := rangeOf(vulnerability.Vulnerability{Constraint: c}); got != "< 8.18.0-16.fc44" {
		t.Errorf("range %q", got)
	}
	if got := rangeOf(vulnerability.Vulnerability{}); got != "" {
		t.Errorf("range of no constraint %q", got)
	}
}

// A match Grype's ignore rules set aside says which rules did.
func TestIgnoreReason(t *testing.T) {
	cases := []struct {
		rules []match.IgnoreRule
		want  string
	}{
		{[]match.IgnoreRule{{Reason: "kernel headers"}, {Reason: "kernel headers"}}, "Grype set it aside: kernel headers"},
		{[]match.IgnoreRule{{Package: match.IgnoreRulePackage{Name: "kernel-headers"}}}, "Grype set it aside: the rule for kernel-headers"},
		{[]match.IgnoreRule{{}}, "an ignore rule of Grype's set it aside"},
	}
	for _, c := range cases {
		if got := ignoreReason(c.rules); got != c.want {
			t.Errorf("ignoreReason(%+v) = %q, want %q", c.rules, got, c.want)
		}
	}
}

// Records name the vulnerability for a package at every version, and say
// which versions are in range: those the matchers reported, never one they
// did not. A lookup by id finds the records of every source, NVD's CPEs
// among them.
func TestIntegrationRecords(t *testing.T) {
	db := integrationDB(t)
	const id = "CVE-2024-42005"
	known, err := db.Lookup([]string{id})
	if err != nil {
		t.Fatal(err)
	}
	if !known.Found || !slices.Contains(known.IDs, "GHSA-pv4p-cwwg-4rph") {
		t.Errorf("lookup found %v, ids %q", known.Found, known.IDs)
	}
	cpe := slices.ContainsFunc(known.Named, func(r findings.Record) bool {
		return r.Ecosystem == "cpe" && r.Package == "djangoproject django" && r.Source == "NVD"
	})
	if !cpe {
		t.Errorf("no NVD CPE record of django among %d", len(known.Named))
	}
	keep := func(ids []string) bool {
		return slices.ContainsFunc(ids, func(i string) bool { return slices.Contains(known.IDs, i) })
	}
	pkgs := []inventory.Package{
		{Ecosystem: inventory.Python, Name: "django", Version: "5.0.1", Paths: []string{"/a/METADATA"}},
		{Ecosystem: inventory.Python, Name: "django", Version: "6.1.1", Paths: []string{"/b/METADATA"}},
	}
	found, records, err := db.MatchPackages(context.Background(), pkgs, "web", keep)
	if err != nil {
		t.Fatal(err)
	}
	affected := map[string]bool{}
	for _, r := range records {
		if r.Location != "web" || r.Source == "" || r.Range == "" {
			t.Errorf("record without location, source or range: %+v", r)
		}
		affected[r.Version] = affected[r.Version] || r.Affected
	}
	if !affected["5.0.1"] || affected["6.1.1"] || len(records) < 2 {
		t.Errorf("in range by version %v, from %d records: want 5.0.1 only", affected, len(records))
	}
	for _, f := range found {
		if !keep(findings.Identifiers(f)) {
			continue
		}
		if f.Version != "5.0.1" || !affected[f.Version] {
			t.Errorf("finding %s %s has no record in range", f.ID, f.Version)
		}
	}
}
