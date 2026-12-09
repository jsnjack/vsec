package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/anchore/grype/grype/vulnerability"

	"github.com/jsnjack/secscan/internal/findings"
)

// Enrich fills in severity, KEV and EPSS where no Grype match supplied them:
// govulncheck's findings carry none, and Fedora's lack KEV and EPSS when Grype
// does not confirm them. It looks up each id of such a finding in the Grype
// database, GitHub advisories before NVD, and also fills in the severity of any
// finding that has none. fs is changed in place.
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
		if described && f.Severity != findings.Unknown {
			continue
		}
		// GitHub's severity first: it rates the package's advisory, as Grype's
		// matches of language packages do.
		ids := append([]string{f.ID}, f.Aliases...)
		slices.SortStableFunc(ids, func(a, b string) int { return lookupRank(a) - lookupRank(b) })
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
			if f.Severity == findings.Unknown {
				f.Severity = severity(m)
			}
			f.KEV = f.KEV || len(m.KnownExploited) > 0
			for _, e := range m.EPSS {
				f.EPSS = max(f.EPSS, e.EPSS)
			}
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
