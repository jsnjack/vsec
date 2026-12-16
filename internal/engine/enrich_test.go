package engine

import (
	"reflect"
	"testing"
	"time"

	"github.com/anchore/grype/grype/vulnerability"

	"github.com/jsnjack/vsec/internal/findings"
)

func TestEnrich(t *testing.T) {
	ownCVSS := []vulnerability.Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L", Metrics: vulnerability.CvssMetrics{BaseScore: 3.7}}}
	nvdCVSS := []vulnerability.Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", Metrics: vulnerability.CvssMetrics{BaseScore: 7.5}}}
	meta := map[string]*vulnerability.Metadata{
		"GHSA-aaaa-bbbb-cccc": {Severity: "Critical", Description: "GitHub's long advisory.",
			Cvss: []vulnerability.Cvss{{Source: "github", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Metrics: vulnerability.CvssMetrics{BaseScore: 9.8}}}},
		"CVE-2026-1": {Severity: "High", Description: "NVD's summary.", Cvss: nvdCVSS, CWEs: []vulnerability.CWE{{CWE: "CWE-400"}},
			KnownExploited: []vulnerability.KnownExploited{{CVE: "CVE-2026-1"}}, EPSS: []vulnerability.EPSS{{EPSS: 0.4, Percentile: 0.97}}},
		"CVE-2026-2": {Severity: "Medium"},
		"CVE-2026-5": {Description: "The finding's own flaw.", Cvss: ownCVSS},
		"CVE-2026-6": {Description: "Another flaw.", Cvss: nvdCVSS, CWEs: []vulnerability.CWE{{CWE: "CWE-400"}}},
	}
	var asked []string
	lookup := func(id, namespace string) (*vulnerability.Metadata, error) {
		if namespace == redHatNamespace {
			return nil, nil // TestEnrichFromRedHat
		}
		asked = append(asked, id)
		return meta[id], nil
	}
	complete := findings.Details{Description: "Grype's own.", CVSS: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", CWEs: []string{"CWE-20"}}
	fs := []findings.Finding{
		// govulncheck alone: GitHub's severity wins, KEV and EPSS come from the
		// CVE, and so do the details: NVD's come first.
		{ID: "CVE-2026-1", Aliases: []string{"GO-2026-1", "GHSA-aaaa-bbbb-cccc"}, Matchers: []string{findings.MatcherGovulncheck}},
		// Fedora's own severity stays; Grype has the CVE's KEV and details.
		{ID: "CVE-2026-1", Severity: findings.Low, Matchers: []string{findings.MatcherFedora}},
		// Grype described it completely: nothing to look up.
		{ID: "CVE-2026-2", Severity: findings.High, Matchers: []string{findings.MatcherGrype}, Details: complete},
		// Grype described it without a severity: its other ids may have one.
		{ID: "GO-2026-3", Aliases: []string{"CVE-2026-2"}, Matchers: []string{findings.MatcherGrype}},
		// Only ids Grype has no records for.
		{ID: "GO-2026-4", Matchers: []string{findings.MatcherGovulncheck}},
		// Two CVEs, as GO-2023-2102 has: the details are the finding's own
		// CVE's, with the gaps filled from the other.
		{ID: "CVE-2026-5", Aliases: []string{"CVE-2026-6", "GHSA-aaaa-bbbb-cccc"}, Matchers: []string{findings.MatcherGovulncheck}},
	}
	if err := enrich(fs, lookup); err != nil {
		t.Fatal(err)
	}
	want := []struct {
		sev     findings.Severity
		kev     bool
		epss    float64
		details findings.Details
	}{
		{findings.Critical, true, 0.4, findings.Details{Description: "NVD's summary.", CVSS: nvdCVSS[0].Vector, CVSSScore: 7.5, CVSSSource: "nvd@nist.gov", CWEs: []string{"CWE-400"}, EPSSPercentile: 0.97}},
		{findings.Low, true, 0.4, findings.Details{Description: "NVD's summary.", CVSS: nvdCVSS[0].Vector, CVSSScore: 7.5, CVSSSource: "nvd@nist.gov", CWEs: []string{"CWE-400"}, EPSSPercentile: 0.97}},
		{findings.High, false, 0, complete},
		{findings.Medium, false, 0, findings.Details{}},
		{findings.Unknown, false, 0, findings.Details{}},
		{findings.Critical, false, 0, findings.Details{Description: "The finding's own flaw.", CVSS: ownCVSS[0].Vector, CVSSScore: 3.7, CVSSSource: "nvd@nist.gov", CWEs: []string{"CWE-400"}}},
	}
	for i, w := range want {
		f := fs[i]
		if f.Severity != w.sev || f.KEV != w.kev || f.EPSS != w.epss {
			t.Errorf("finding %d (%s): severity %v, KEV %v, EPSS %v; want %v, %v, %v", i, f.ID, f.Severity, f.KEV, f.EPSS, w.sev, w.kev, w.epss)
		}
		if !reflect.DeepEqual(f.Details, w.details) {
			t.Errorf("finding %d (%s): details\n%+v\nwant\n%+v", i, f.ID, f.Details, w.details)
		}
	}
	wantAsked := []string{"GHSA-aaaa-bbbb-cccc", "CVE-2026-1", "CVE-2026-1", "CVE-2026-2", "GHSA-aaaa-bbbb-cccc", "CVE-2026-5", "CVE-2026-6"}
	if !reflect.DeepEqual(asked, wantAsked) {
		t.Errorf("looked up %v, want %v", asked, wantAsked)
	}
}

// Red Hat's record fills what NVD and GitHub leave open, and its page is the
// one to read while NVD does not have the CVE; it overrides neither.
func TestEnrichFromRedHat(t *testing.T) {
	const vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H"
	nvdPage := func(id string) string { return "https://nvd.nist.gov/vuln/detail/" + id }
	page := func(id string) string { return "https://access.redhat.com/security/cve/" + id }
	redHat := func(id string) *vulnerability.Metadata {
		return &vulnerability.Metadata{Severity: "Medium", DataSource: page(id), Description: "Red Hat's summary.",
			Cvss: []vulnerability.Cvss{{Version: "3.1", Vector: vector, Metrics: vulnerability.CvssMetrics{BaseScore: 6.5}}}}
	}
	meta := map[string]*vulnerability.Metadata{
		// Grype answers for an id NVD lacks with the provider's name alone.
		"nvd CVE-2026-1":  {DataSource: "nvd"},
		"rhel CVE-2026-1": redHat("CVE-2026-1"),
		// NVD has it but has not analysed it.
		"nvd CVE-2026-2":  {DataSource: nvdPage("CVE-2026-2"), Description: "NVD's summary."},
		"rhel CVE-2026-2": redHat("CVE-2026-2"),
		// NVD answers everything.
		"nvd CVE-2026-3": {Namespace: "nvd:cpe", DataSource: nvdPage("CVE-2026-3"), Severity: "High", Description: "NVD's summary.",
			Cvss: []vulnerability.Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: vector, Metrics: vulnerability.CvssMetrics{BaseScore: 7.1}}}},
		"rhel CVE-2026-3": redHat("CVE-2026-3"),
		// Neither has it.
		"nvd CVE-2026-4":  {DataSource: "nvd"},
		"rhel CVE-2026-4": {DataSource: "rhel"},
	}
	lookup := func(id, namespace string) (*vulnerability.Metadata, error) {
		if namespace == redHatNamespace {
			return meta["rhel "+id], nil
		}
		return meta["nvd "+id], nil
	}
	fs := []findings.Finding{{ID: "CVE-2026-1"}, {ID: "CVE-2026-2"}, {ID: "CVE-2026-3"}, {ID: "CVE-2026-4"},
		{ID: "CVE-2026-1", Severity: findings.Low, SeverityFrom: "Fedora"}}
	if err := enrich(fs, lookup); err != nil {
		t.Fatal(err)
	}
	want := []struct {
		sev     findings.Severity
		from    string
		details findings.Details
	}{
		{findings.Medium, "Red Hat", findings.Details{Description: "Red Hat's summary.", CVSS: vector, CVSSScore: 6.5, CVSSSource: "Red Hat", Page: page("CVE-2026-1")}},
		{findings.Medium, "Red Hat", findings.Details{Description: "NVD's summary.", CVSS: vector, CVSSScore: 6.5, CVSSSource: "Red Hat"}},
		{findings.High, "NVD", findings.Details{Description: "NVD's summary.", CVSS: vector, CVSSScore: 7.1, CVSSSource: "nvd@nist.gov"}},
		{findings.Unknown, "", findings.Details{}},
		{findings.Low, "Fedora", findings.Details{Description: "Red Hat's summary.", CVSS: vector, CVSSScore: 6.5, CVSSSource: "Red Hat", Page: page("CVE-2026-1")}},
	}
	for i, w := range want {
		if f := fs[i]; f.Severity != w.sev || f.SeverityFrom != w.from || !reflect.DeepEqual(f.Details, w.details) {
			t.Errorf("finding %d (%s): %v from %q\n%+v\nwant %v from %q\n%+v", i, f.ID, f.Severity, f.SeverityFrom, f.Details, w.sev, w.from, w.details)
		}
	}
}

func TestDetailsOf(t *testing.T) {
	added := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	due := added.AddDate(0, 0, 21)
	m := &vulnerability.Metadata{
		Description: "  A flaw.  ",
		Cvss: []vulnerability.Cvss{
			{Source: "nvd@nist.gov", Version: "4.0", Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Metrics: vulnerability.CvssMetrics{BaseScore: 9.3}},
			{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Metrics: vulnerability.CvssMetrics{BaseScore: 9.8}},
		},
		CWEs:           []vulnerability.CWE{{CWE: "CWE-787"}, {CWE: "CWE-787"}, {CWE: "CWE-20"}},
		EPSS:           []vulnerability.EPSS{{EPSS: 0.2, Percentile: 0.95}},
		KnownExploited: []vulnerability.KnownExploited{{DateAdded: &added, DueDate: &due, KnownRansomwareCampaignUse: "Known"}},
	}
	got := detailsOf(m)
	want := findings.Details{
		Description: "A flaw.", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSSScore: 9.8, CVSSSource: "nvd@nist.gov",
		CWEs: []string{"CWE-787", "CWE-20"}, EPSSPercentile: 0.95, KEVAdded: added, KEVDue: due, Ransomware: true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("detailsOf =\n%+v\nwant\n%+v", got, want)
	}
}

func TestFixDate(t *testing.T) {
	early, late := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	fix := vulnerability.Fix{Available: []vulnerability.FixAvailable{{Version: "2.0", Date: late}, {Version: "1.9", Date: early}, {Version: "1.8"}}}
	if got := fixDate(fix); !got.Equal(early) {
		t.Errorf("fixDate = %v, want %v", got, early)
	}
	if got := fixDate(vulnerability.Fix{}); !got.IsZero() {
		t.Errorf("fixDate without dates = %v, want zero", got)
	}
}
