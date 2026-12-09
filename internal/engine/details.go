package engine

import (
	"strings"
	"time"

	"github.com/anchore/grype/grype/vulnerability"

	"github.com/jsnjack/secscan/internal/findings"
)

// detailsOf reads what the report needs about a vulnerability from its Grype
// metadata: description, CVSS, weakness types, EPSS percentile and KEV dates.
func detailsOf(m *vulnerability.Metadata) findings.Details {
	var d findings.Details
	if m == nil {
		return d
	}
	d.Description = clipText(strings.TrimSpace(m.Description), maxDescription)
	if c, ok := preferredCVSS(m.Cvss); ok {
		d.CVSS, d.CVSSScore, d.CVSSSource = c.Vector, c.Metrics.BaseScore, c.Source
	}
	seen := map[string]bool{}
	for _, c := range m.CWEs {
		if c.CWE != "" && !seen[c.CWE] {
			seen[c.CWE] = true
			d.CWEs = append(d.CWEs, c.CWE)
		}
	}
	for _, e := range m.EPSS {
		d.EPSSPercentile = max(d.EPSSPercentile, e.Percentile)
	}
	for _, k := range m.KnownExploited {
		if k.DateAdded != nil && (d.KEVAdded.IsZero() || k.DateAdded.Before(d.KEVAdded)) {
			d.KEVAdded = k.DateAdded.UTC()
		}
		if k.DueDate != nil && (d.KEVDue.IsZero() || k.DueDate.Before(d.KEVDue)) {
			d.KEVDue = k.DueDate.UTC()
		}
		d.Ransomware = d.Ransomware || strings.EqualFold(k.KnownRansomwareCampaignUse, "known")
	}
	return d
}

// maxDescription keeps the report small: GitHub's advisories can run to pages,
// and the report needs the summary at their start.
const maxDescription = 1200

func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimSpace(string(r[:n-1])) + "…"
}

// preferredCVSS picks the CVSS vector to show. Grype lists a record's scores
// with the preferred source first, usually NVD's primary score; among them the
// first version 3 vector wins, which customers' scanners show too, then
// version 4, then any other.
func preferredCVSS(all []vulnerability.Cvss) (vulnerability.Cvss, bool) {
	for _, prefix := range []string{"3", "4", ""} {
		for _, c := range all {
			if c.Vector != "" && strings.HasPrefix(c.Version, prefix) {
				return c, true
			}
		}
	}
	return vulnerability.Cvss{}, false
}

// recordStatus keeps a CVE record's state when it is not active.
func recordStatus(s string) string {
	switch strings.ToLower(s) {
	case findings.StatusRejected, findings.StatusDisputed, findings.StatusAnalyzing:
		return strings.ToLower(s)
	}
	return ""
}

// fixDate returns when the earliest fix was released, from Grype's record of
// when each fixed version became available; zero when it has none.
func fixDate(fix vulnerability.Fix) time.Time {
	var first time.Time
	for _, a := range fix.Available {
		if !a.Date.IsZero() && (first.IsZero() || a.Date.Before(first)) {
			first = a.Date.UTC()
		}
	}
	return first
}
