package fedora

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Fixes returns, for every Fedora release vsec has data for, the builds whose
// updates name one of ids as fixed, whatever a target holds. Each is a record
// without an installed version: Package is the source package, FixedIn the
// build's version and Advisory the update.
func (m *Matcher) Fixes(ctx context.Context, ids []string) ([]findings.Record, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, 0, 2*len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	for _, id := range ids {
		args = append(args, id)
	}
	// A build of an update that names CVEs only for other builds fixes none of
	// them; an update that names none is known by its own id.
	rows, err := m.db.QueryContext(ctx, `
		SELECT u.release, u.alias, u.severity, u.date_pushed, b.name, b.epoch, b.version, b.rel, COALESCE(c.cve, u.alias)
		FROM fedora_updates u
		JOIN fedora_builds b ON b.alias = u.alias
		LEFT JOIN fedora_cves c ON c.alias = u.alias AND (c.build = b.nvr OR c.build = '')
		WHERE c.cve IN (`+marks+`)
			OR (u.alias IN (`+marks+`) AND NOT EXISTS (SELECT 1 FROM fedora_cves x WHERE x.alias = u.alias))
		ORDER BY u.release, b.name, u.date_pushed`, args...)
	if err != nil {
		return nil, fmt.Errorf("look up Fedora updates of %s: %w", strings.Join(ids, ", "), err)
	}
	defer closeRows(ctx, rows)
	var out []findings.Record
	for rows.Next() {
		var release int
		var alias, severity, pushed, name, id string
		var evr EVR
		if err := rows.Scan(&release, &alias, &severity, &pushed, &name, &evr.Epoch, &evr.Version, &evr.Release, &id); err != nil {
			return nil, fmt.Errorf("read Fedora updates: %w", err)
		}
		r := findings.Record{Source: UpdatesSource(release), Range: "< " + evr.String()}
		r.Ecosystem, r.Package, r.SourcePackage, r.ID = inventory.RPM, name, name, id
		r.FixedIn, r.FixState, r.Advisory, r.FixDate = evr.String(), findings.FixAvailable, alias, parseStored(pushed)
		r.Severity = findings.ParseSeverity(severity)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Fedora updates: %w", err)
	}
	testing, err := m.testingRecords(ctx, ids)
	return append(out, testing...), err
}

// testingRecords returns the builds of the updates in testing that name one
// of ids, also one named for the whole update, as Fixes does. Each gives no fix: a user of the release does not get it yet.
func (m *Matcher) testingRecords(ctx context.Context, ids []string) ([]findings.Record, error) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := m.db.QueryContext(ctx, `SELECT release, alias, name, epoch, version, rel, cve FROM fedora_testing
		WHERE cve IN (`+strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`) ORDER BY release, name, alias`, args...)
	if err != nil {
		return nil, fmt.Errorf("look up Fedora updates in testing of %s: %w", strings.Join(ids, ", "), err)
	}
	defer closeRows(ctx, rows)
	var out []findings.Record
	for rows.Next() {
		var release int
		var alias, name, id string
		var evr EVR
		if err := rows.Scan(&release, &alias, &name, &evr.Epoch, &evr.Version, &evr.Release, &id); err != nil {
			return nil, fmt.Errorf("read Fedora updates in testing: %w", err)
		}
		r := findings.Record{Source: "Fedora " + strconv.Itoa(release) + " testing", Range: "< " + evr.String()}
		r.Ecosystem, r.Package, r.SourcePackage, r.ID = inventory.RPM, name, name, id
		r.FixState, r.FixInTesting = findings.FixNone, name+"-"+evr.Version+"-"+evr.Release
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Fedora updates in testing: %w", err)
	}
	return out, nil
}

// UpdateCVEs returns the CVE ids that the Fedora update alias names, and
// whether vsec's data holds the update.
func (m *Matcher) UpdateCVEs(ctx context.Context, alias string) ([]string, bool, error) {
	var n int
	if err := m.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM fedora_updates WHERE alias = ?) + (SELECT COUNT(*) FROM fedora_testing WHERE alias = ?)`, alias, alias).Scan(&n); err != nil {
		return nil, false, fmt.Errorf("look up Fedora update %s: %w", alias, err)
	}
	if n == 0 {
		return nil, false, nil
	}
	rows, err := m.db.QueryContext(ctx, `SELECT cve FROM fedora_cves WHERE alias = ? UNION SELECT cve FROM fedora_testing WHERE alias = ? ORDER BY cve`, alias, alias)
	if err != nil {
		return nil, true, fmt.Errorf("look up the CVEs of Fedora update %s: %w", alias, err)
	}
	defer closeRows(ctx, rows)
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, true, fmt.Errorf("read the CVEs of Fedora update %s: %w", alias, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, true, fmt.Errorf("read the CVEs of Fedora update %s: %w", alias, err)
	}
	return ids, true, nil
}

// UpdatesSource names vsec's own Fedora data for a release, as records give
// their source.
func UpdatesSource(release int) string {
	return "Fedora " + strconv.Itoa(release) + " updates"
}

// Records turns what MatchDetailed found for an inventory into records: the
// fixes the installed builds lack are affected, those they contain are not.
func (r MatchResult) Records(release int) []findings.Record {
	out := make([]findings.Record, 0, len(r.Missing)+len(r.FixedInInstalled))
	for _, m := range r.Missing {
		out = append(out, findings.Record{Finding: m.Finding, Source: UpdatesSource(release), Range: "< " + m.FixedIn, Affected: true})
	}
	for _, m := range r.FixedInInstalled {
		out = append(out, findings.Record{Finding: m.Finding, Source: UpdatesSource(release), Range: "< " + m.FixedIn})
	}
	return out
}
