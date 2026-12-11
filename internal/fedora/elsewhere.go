package fedora

import (
	"context"
	"fmt"
	"regexp"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// distTag is the release's dist tag in an RPM release, such as .fc45 in
// 5.fc45: the same build for two Fedora releases differs only there.
var distTag = regexp.MustCompile(`\.(?:fc|eln)\d+`)

// FixedElsewhere returns the ids that Fedora's data names, in another Fedora
// release, for the same build as an installed RPM that bundles language
// packages, or an earlier one of the same version: the same version and a
// release number not above it. Fedora fixes the packages an RPM bundles with
// patches and names the CVE in one release's update only: nodejs22
// 22.23.4-5.fc45 patched pacote's CVE-2026-9496 as 22.23.4-4 says in its
// changelog, and only the Fedora 46 update of 22.23.4-5 names it. A build of
// another version is no evidence, as its branch may lack the patch. The ids
// count as fixed in each binary RPM of the build that owns language packages.
func (m *Matcher) FixedElsewhere(ctx context.Context, release int, pkgs []inventory.Package) ([]findings.Finding, error) {
	owners := map[string]bool{}
	for _, p := range pkgs {
		if p.RPM != "" {
			owners[p.RPM] = true
		}
	}
	var rpms []inventory.Package
	for _, p := range pkgs {
		if p.Ecosystem == inventory.RPM && owners[p.Name] {
			rpms = append(rpms, p)
		}
	}
	var out []findings.Finding
	for _, g := range bySource(rpms) {
		name, src, err := ParseSourceRPM(g.srpm)
		if err != nil {
			continue
		}
		ids, err := m.fixedElsewhere(ctx, release, name, src)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			for _, p := range g.pkgs {
				out = append(out, findings.Finding{Ecosystem: inventory.RPM, Package: p.Name, Version: p.Version, ID: id, Matchers: []string{findings.MatcherFedora}, Data: findings.DataFedora})
			}
		}
	}
	return out, nil
}

// fixedElsewhere returns the ids that builds of the source package name in
// other releases fix, attributed to the build itself, when the build has the
// installed version and a release number not above the installed one.
func (m *Matcher) fixedElsewhere(ctx context.Context, release int, name string, installed EVR) ([]string, error) {
	rows, err := m.db.QueryContext(ctx, `
		SELECT DISTINCT b.version, b.rel, c.cve
		FROM fedora_builds b
		JOIN fedora_updates u ON u.alias = b.alias
		JOIN fedora_cves c ON c.alias = b.alias AND c.build = b.nvr
		WHERE b.name = ? AND u.release != ? AND b.version = ?`, name, release, installed.Version)
	if err != nil {
		return nil, fmt.Errorf("read Fedora builds of %s in other releases: %w", name, err)
	}
	defer closeRows(ctx, rows)
	mine := EVR{Version: installed.Version, Release: undist(installed.Release)}
	var ids []string
	seen := map[string]bool{}
	for rows.Next() {
		var version, rel, id string
		if err := rows.Scan(&version, &rel, &id); err != nil {
			return nil, fmt.Errorf("read Fedora builds of %s in other releases: %w", name, err)
		}
		if CompareEVR(EVR{Version: version, Release: undist(rel)}, mine) <= 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// undist drops the dist tag and what follows it from an RPM release: 5.fc45 → 5.
func undist(rel string) string {
	if loc := distTag.FindStringIndex(rel); loc != nil {
		return rel[:loc[0]]
	}
	return rel
}
