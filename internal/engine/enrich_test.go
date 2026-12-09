package engine

import (
	"reflect"
	"testing"

	"github.com/anchore/grype/grype/vulnerability"

	"github.com/jsnjack/secscan/internal/findings"
)

func TestEnrich(t *testing.T) {
	meta := map[string]*vulnerability.Metadata{
		"GHSA-aaaa-bbbb-cccc": {Severity: "Critical"},
		"CVE-2026-1":          {Severity: "High", KnownExploited: []vulnerability.KnownExploited{{CVE: "CVE-2026-1"}}, EPSS: []vulnerability.EPSS{{EPSS: 0.4}}},
		"CVE-2026-2":          {Severity: "Medium"},
	}
	var asked []string
	lookup := func(id string) (*vulnerability.Metadata, error) {
		asked = append(asked, id)
		return meta[id], nil
	}
	fs := []findings.Finding{
		// govulncheck alone: GitHub's severity wins, KEV and EPSS come from the CVE.
		{ID: "CVE-2026-1", Aliases: []string{"GO-2026-1", "GHSA-aaaa-bbbb-cccc"}, Matchers: []string{findings.MatcherGovulncheck}},
		// Fedora's own severity stays; Grype has the CVE's KEV.
		{ID: "CVE-2026-1", Severity: findings.Low, Matchers: []string{findings.MatcherFedora}},
		// Grype described it: nothing to look up.
		{ID: "CVE-2026-2", Severity: findings.High, Matchers: []string{findings.MatcherGrype}},
		// Grype described it without a severity: its other ids may have one.
		{ID: "GO-2026-3", Aliases: []string{"CVE-2026-2"}, Matchers: []string{findings.MatcherGrype}},
		// Only ids Grype has no records for.
		{ID: "GO-2026-4", Matchers: []string{findings.MatcherGovulncheck}},
	}
	if err := enrich(fs, lookup); err != nil {
		t.Fatal(err)
	}
	want := []struct {
		sev  findings.Severity
		kev  bool
		epss float64
	}{
		{findings.Critical, true, 0.4},
		{findings.Low, true, 0.4},
		{findings.High, false, 0},
		{findings.Medium, false, 0},
		{findings.Unknown, false, 0},
	}
	for i, w := range want {
		if f := fs[i]; f.Severity != w.sev || f.KEV != w.kev || f.EPSS != w.epss {
			t.Errorf("finding %d (%s): severity %v, KEV %v, EPSS %v; want %v, %v, %v", i, f.ID, f.Severity, f.KEV, f.EPSS, w.sev, w.kev, w.epss)
		}
	}
	wantAsked := []string{"GHSA-aaaa-bbbb-cccc", "CVE-2026-1", "CVE-2026-1", "CVE-2026-2"}
	if !reflect.DeepEqual(asked, wantAsked) {
		t.Errorf("looked up %v, want %v", asked, wantAsked)
	}
}
