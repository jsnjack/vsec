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
// finding: GitHub advisories before NVD for the severity, NVD first for the
// details. fs is changed in place.
func (d *DB) Enrich(fs []findings.Finding) error {
	cache := map[string]*vulnerability.Metadata{}
	return enrich(fs, func(id string) (*vulnerability.Metadata, error) {
		if m, ok := cache[id]; ok {
			return m, nil
		}
		// Deprecated for matches, which now carry their metadata; it is still
		// the only lookup of one record by id. FindVulnerabilities by id
		// returns a record per affected package, each with its own metadata.
		m, err := d.provider.VulnerabilityMetadata(vulnerability.Reference{ID: id, Namespace: metadataNamespace(id)}) //nolint:staticcheck // see above
		if err != nil {
			return nil, fmt.Errorf("look up %s: %w", id, err)
		}
		cache[id] = m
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

func enrich(fs []findings.Finding, lookup func(id string) (*vulnerability.Metadata, error)) error {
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
		var found []*vulnerability.Metadata
		for _, id := range ids {
			if metadataNamespace(id) == "" {
				continue
			}
			m, err := lookup(id)
			if err != nil {
				return err
			}
			if m == nil {
				continue
			}
			found = append(found, m)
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
		// NVD's details first: its descriptions are short and its CVSS vector
		// is the one customers' scanners show.
		for j := len(found) - 1; j >= 0; j-- {
			f.Details.Fill(detailsOf(found[j]))
		}
	}
	return nil
}

func lookupRank(id string) int {
	if strings.HasPrefix(id, "GHSA-") {
		return 0
	}
	return 1
}
