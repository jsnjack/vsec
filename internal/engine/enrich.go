package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/anchore/grype/grype/vulnerability"

	"github.com/jsnjack/vsec/internal/findings"
)

// Enrich completes what the report needs about each finding from the Grype
// database: severity, KEV and EPSS where no Grype match supplied them, as for
// govulncheck's findings and the Fedora findings Grype does not confirm, and
// the vulnerability details (CVSS, weakness types, description) that a match's
// own record lacks, as Fedora's and Go's records do. It looks up each id of a
// finding: GitHub advisories before NVD for the severity; for the details the
// finding's own id first, then its other CVEs, then GitHub advisories. Red
// Hat's record of a CVE fills what is then still missing: Red Hat rates and
// describes a CVE days before NVD does, and links the page that explains it
// while NVD has none. fs is changed in place.
func (d *DB) Enrich(fs []findings.Finding) error {
	cache := map[string]*vulnerability.Metadata{}
	return enrich(fs, func(id, namespace string) (*vulnerability.Metadata, error) {
		key := namespace + "\x00" + id
		if m, ok := cache[key]; ok {
			return m, nil
		}
		// Deprecated for matches, which now carry their metadata; it is still
		// the only lookup of one record by id. FindVulnerabilities by id
		// returns a record per affected package, each with its own metadata.
		m, err := d.provider.VulnerabilityMetadata(vulnerability.Reference{ID: id, Namespace: namespace}) //nolint:staticcheck // see above
		if err != nil {
			return nil, fmt.Errorf("look up %s: %w", id, err)
		}
		cache[key] = m
		return m, nil
	})
}

// metadataNamespace names the Grype provider that holds a vulnerability id's
// record; the database looks records up by provider.
func metadataNamespace(id string) string {
	switch {
	case strings.HasPrefix(id, "GHSA-"):
		return "github:language"
	case strings.HasPrefix(id, "CVE-"):
		return "nvd:cpe"
	}
	return ""
}

// redHatNamespace names Grype's provider of Red Hat's CVE records.
const redHatNamespace = "rhel"

func enrich(fs []findings.Finding, lookup func(id, namespace string) (*vulnerability.Metadata, error)) error {
	for i := range fs {
		f := &fs[i]
		described := slices.Contains(f.Matchers, findings.MatcherGrype) || slices.Contains(f.Matchers, findings.MatcherVendored)
		complete := f.Details.CVSS != "" && f.Details.Description != "" && len(f.Details.CWEs) > 0
		if described && f.Severity != findings.Unknown && complete {
			continue
		}
		// GitHub's severity first: it rates the package's advisory, as Grype's
		// matches of language packages do.
		ids := append([]string{f.ID}, f.Aliases...)
		slices.SortStableFunc(ids, func(a, b string) int { return lookupRank(a) - lookupRank(b) })
		var found []record
		for _, id := range ids {
			if metadataNamespace(id) == "" {
				continue
			}
			m, err := lookup(id, metadataNamespace(id))
			if err != nil {
				return err
			}
			if m == nil {
				continue
			}
			found = append(found, record{id, m})
			if f.Severity == findings.Unknown {
				f.Severity = severity(m)
				if f.Severity != findings.Unknown {
					f.SeverityFrom = raterOf(m.Namespace)
				}
			}
			f.KEV = f.KEV || len(m.KnownExploited) > 0
			for _, e := range m.EPSS {
				f.EPSS = max(f.EPSS, e.EPSS)
			}
		}
		// The finding's own record describes it; another CVE of the same
		// finding is a different flaw. NVD's records come before GitHub's:
		// their descriptions are short and their CVSS vector is the one
		// customers' scanners show.
		slices.SortStableFunc(found, func(a, b record) int { return detailRank(a.id, f.ID) - detailRank(b.id, f.ID) })
		for _, r := range found {
			f.Details.Fill(detailsOf(r.meta))
		}
		if err := fillFromRedHat(f, found, lookup); err != nil {
			return err
		}
	}
	return nil
}

// fillFromRedHat completes f from Red Hat's records of its CVEs, its own id
// first, when found, the records looked up before, left it without a
// severity, a score or a description.
func fillFromRedHat(f *findings.Finding, found []record, lookup func(id, namespace string) (*vulnerability.Metadata, error)) error {
	if f.Severity != findings.Unknown && f.Details.CVSS != "" && f.Details.Description != "" {
		return nil
	}
	for _, id := range append([]string{f.ID}, f.Aliases...) {
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		m, err := lookup(id, redHatNamespace)
		if err != nil {
			return err
		}
		if !hasRecord(m) {
			continue
		}
		if s := severity(m); f.Severity == findings.Unknown && s != findings.Unknown {
			f.Severity, f.SeverityFrom = s, raterOf(redHatNamespace)
		}
		f.KEV = f.KEV || len(m.KnownExploited) > 0
		for _, e := range m.EPSS {
			f.EPSS = max(f.EPSS, e.EPSS)
		}
		d := detailsOf(m)
		if d.CVSS != "" && d.CVSSSource == "" {
			d.CVSSSource = raterOf(redHatNamespace)
		}
		inNVD := slices.ContainsFunc(found, func(r record) bool { return r.id == id && hasRecord(r.meta) })
		if id == f.ID && !inNVD {
			d.Page = m.DataSource
		}
		f.Details.Fill(d)
	}
	return nil
}

// hasRecord reports whether m comes from a record: for an id a provider does
// not have, Grype answers with the provider's name where a record has its page.
func hasRecord(m *vulnerability.Metadata) bool {
	return m != nil && strings.HasPrefix(m.DataSource, "https://")
}

// record is the Grype metadata of one id of a finding.
type record struct {
	id   string
	meta *vulnerability.Metadata
}

// detailRank orders the records that fill in a finding's details: its own
// id, then other CVEs, then the rest.
func detailRank(id, own string) int {
	switch {
	case id == own:
		return 0
	case strings.HasPrefix(id, "CVE-"):
		return 1
	}
	return 2
}

func lookupRank(id string) int {
	if strings.HasPrefix(id, "GHSA-") {
		return 0
	}
	return 1
}
