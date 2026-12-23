package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

// Inventory is one saved inventory in the index.
type Inventory struct {
	ID      string
	Kind    string
	Product string
	Commit  string
	Digest  string
	Refs    []string
	Distro  string // such as fedora:44
	Path    string // directory in the archive
	Created time.Time
}

// SaveInventory adds an inventory to the index; a known one keeps its row.
func (s *Store) SaveInventory(ctx context.Context, inv Inventory) error {
	refs, err := json.Marshal(inv.Refs)
	if err != nil {
		return fmt.Errorf("encode refs: %w", err)
	}
	if _, err := s.local.ExecContext(ctx, `INSERT OR IGNORE INTO inventories(id, kind, product, commit_id, digest, refs, distro, path, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inv.ID, inv.Kind, inv.Product, inv.Commit, inv.Digest, string(refs), inv.Distro, inv.Path, formatTime(inv.Created)); err != nil {
		return fmt.Errorf("save inventory %s: %w", inv.ID, err)
	}
	return nil
}

// Inventories lists every saved inventory.
func (s *Store) Inventories(ctx context.Context) ([]Inventory, error) {
	rows, err := s.local.QueryContext(ctx, `SELECT id, kind, product, commit_id, digest, refs, distro, path, created_at FROM inventories ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list inventories: %w", err)
	}
	defer closeRows(rows)
	var out []Inventory
	for rows.Next() {
		var inv Inventory
		var refs, created string
		if err := rows.Scan(&inv.ID, &inv.Kind, &inv.Product, &inv.Commit, &inv.Digest, &refs, &inv.Distro, &inv.Path, &created); err != nil {
			return nil, fmt.Errorf("scan inventory: %w", err)
		}
		if err := json.Unmarshal([]byte(refs), &inv.Refs); err != nil {
			return nil, fmt.Errorf("parse refs of %s: %w", inv.ID, err)
		}
		if inv.Created, err = parseTime(created); err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read inventories: %w", err)
	}
	return out, nil
}

// Release is one saved release.
type Release struct {
	Product     string
	Release     string
	Commit      string
	Scanned     time.Time
	Inventories map[string]string // image name, or "source", → inventory id
	// Policy is the priority settings the release's last scan used, for its
	// report; nil for a release saved before vsec saved them.
	Policy *findings.Policy
}

// storedPolicy is a findings.Policy as the releases table keeps it, with
// severities by name.
type storedPolicy struct {
	EPSS      float64           `json:"epss"`
	Deadlines map[string]int    `json:"deadlines,omitempty"`
	Exposure  map[string]string `json:"exposure,omitempty"`
}

func encodePolicy(p *findings.Policy) (string, error) {
	if p == nil {
		return "", nil
	}
	sp := storedPolicy{EPSS: p.EPSS, Exposure: p.Exposure}
	for sev, days := range p.Deadlines {
		if sp.Deadlines == nil {
			sp.Deadlines = map[string]int{}
		}
		sp.Deadlines[sev.String()] = days
	}
	data, err := json.Marshal(sp)
	if err != nil {
		return "", fmt.Errorf("encode priority settings: %w", err)
	}
	return string(data), nil
}

func decodePolicy(raw string) (*findings.Policy, error) {
	if raw == "" {
		return nil, nil
	}
	var sp storedPolicy
	if err := json.Unmarshal([]byte(raw), &sp); err != nil {
		return nil, fmt.Errorf("parse priority settings: %w", err)
	}
	p := &findings.Policy{EPSS: sp.EPSS, Exposure: sp.Exposure}
	for name, days := range sp.Deadlines {
		if p.Deadlines == nil {
			p.Deadlines = map[findings.Severity]int{}
		}
		p.Deadlines[findings.ParseSeverity(name)] = days
	}
	return p, nil
}

// SaveRelease adds or refreshes a release in the index. A release saved
// again gets the time and priority settings of the new scan.
func (s *Store) SaveRelease(ctx context.Context, r Release) error {
	policy, err := encodePolicy(r.Policy)
	if err != nil {
		return err
	}
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO releases(product, release, commit_id, scanned_at, policy) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(product, release) DO UPDATE SET scanned_at = excluded.scanned_at,
				policy = CASE WHEN excluded.policy = '' THEN releases.policy ELSE excluded.policy END`,
			r.Product, r.Release, r.Commit, formatTime(r.Scanned), policy); err != nil {
			return fmt.Errorf("save release %s %s: %w", r.Product, r.Release, err)
		}
		for name, id := range r.Inventories {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO release_inventories(product, release, name, inventory_id) VALUES (?, ?, ?, ?)`, r.Product, r.Release, name, id); err != nil {
				return fmt.Errorf("save release inventory %s: %w", name, err)
			}
		}
		return nil
	})
}

// Release reads a saved release, or nil.
func (s *Store) Release(ctx context.Context, product, release string) (*Release, error) {
	r := &Release{Product: product, Release: release, Inventories: map[string]string{}}
	var scanned, policy string
	err := s.local.QueryRowContext(ctx, `SELECT commit_id, scanned_at, policy FROM releases WHERE product = ? AND release = ?`, product, release).Scan(&r.Commit, &scanned, &policy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read release %s %s: %w", product, release, err)
	}
	if r.Scanned, err = parseTime(scanned); err != nil {
		return nil, err
	}
	if r.Policy, err = decodePolicy(policy); err != nil {
		return nil, fmt.Errorf("read release %s %s: %w", product, release, err)
	}
	rows, err := s.local.QueryContext(ctx, `SELECT name, inventory_id FROM release_inventories WHERE product = ? AND release = ?`, product, release)
	if err != nil {
		return nil, fmt.Errorf("read release inventories: %w", err)
	}
	defer closeRows(rows)
	for rows.Next() {
		var name, id string
		if err := rows.Scan(&name, &id); err != nil {
			return nil, fmt.Errorf("scan release inventory: %w", err)
		}
		r.Inventories[name] = id
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read release inventories: %w", err)
	}
	return r, nil
}

// Names returns the name the release gives each of its inventories, by
// inventory id; of several names for one inventory, the first in order.
func (r *Release) Names() map[string]string {
	out := map[string]string{}
	for name, id := range r.Inventories {
		if old, ok := out[id]; !ok || name < old {
			out[id] = name
		}
	}
	return out
}

// ReleaseFindings returns the open findings of a saved release, each under the
// name the release gives its inventory. The history keeps one location per
// inventory, from the scan that last matched it, and an image that another
// release or an image pattern also read may have another name there.
func (s *Store) ReleaseFindings(ctx context.Context, r *Release) ([]History, error) {
	names := r.Names()
	hist, err := s.OpenFindings(ctx, slices.Sorted(maps.Keys(names)))
	if err != nil {
		return nil, err
	}
	for i := range hist {
		hist[i].Location = names[hist[i].Inventory]
	}
	return hist, nil
}

// Location returns the name an inventory's findings were last recorded
// under, or "" when the history has none.
func (s *Store) Location(ctx context.Context, inventoryID string) (string, error) {
	var location string
	err := s.local.QueryRowContext(ctx, `SELECT f.location FROM findings f JOIN snapshots s ON s.id = f.last_seen WHERE f.inventory_id = ? ORDER BY f.gone_at IS NULL DESC, s.time DESC LIMIT 1`, inventoryID).Scan(&location)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read location of %s: %w", inventoryID, err)
	}
	return location, nil
}

// Releases lists the saved releases of every product, oldest first.
func (s *Store) Releases(ctx context.Context) ([]Release, error) {
	rows, err := s.local.QueryContext(ctx, `SELECT product, release FROM releases ORDER BY product, scanned_at`)
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	var keys [][2]string
	for rows.Next() {
		var k [2]string
		if err := rows.Scan(&k[0], &k[1]); err != nil {
			closeRows(rows)
			return nil, fmt.Errorf("scan release: %w", err)
		}
		keys = append(keys, k)
	}
	err = rows.Err()
	closeRows(rows)
	if err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
	}
	var out []Release
	for _, k := range keys {
		r, err := s.Release(ctx, k[0], k[1])
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, nil
}

// DataKey identifies what matching against a snapshot depends on: the
// version of every source and of the vsec that matches, so an upgrade that
// changes matching matches every inventory again. Two snapshots with the same
// key give the same matches.
func DataKey(snap *Snapshot) string {
	if snap == nil {
		return ""
	}
	parts := []string{"vsec=" + snap.MatchedBy}
	for _, src := range snap.Sources {
		parts = append(parts, src.Name+"="+src.Version)
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:8])
}

// Change counts what one matching run changed in an inventory's history.
type Change struct {
	New      int // findings seen for the first time
	Gone     int // findings no longer reported
	Kept     int // findings seen before and again now
	Reopened int // findings reported again after they were marked gone
	// Stale says nothing was recorded: the inventory's history holds newer
	// data already, as when a long rescan overlaps an update and a scan.
	Stale bool

	Added []findings.Finding // the new findings
}

// storedFinding is a finding's row in the history, as far as recording needs it.
type storedFinding struct {
	key       string
	pkg       string // ecosystem, package and version, as pkgVersion gives them
	ids       []string
	firstSeen int64
	gone      bool
}

func pkgVersion(ecosystem, name, version string) string {
	return ecosystem + "\x00" + name + "\x00" + version
}

// RecordFindings stores the findings of one inventory matched against a
// snapshot. A finding is one already stored when a row of the same package
// version shares an id with it, open or marked gone, so first seen never moves
// later: a GHSA that gains a CVE id, which becomes its primary id, keeps the
// row's first seen and replaces the row, and a finding that comes back after
// it was marked gone keeps its first seen and records the snapshot it came
// back in. Every finding gets the snapshot as last seen, and stored findings
// no longer reported are marked gone. A snapshot older than one the
// inventory's history holds is not recorded. Snapshots are compared by their
// time: a data file copied from another machine can bring an older snapshot
// that gets a higher id here.
func (s *Store) RecordFindings(ctx context.Context, inventoryID string, snap *Snapshot, list []findings.Finding) (Change, error) {
	var ch Change
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		times, newest, err := historyTimes(ctx, tx, inventoryID)
		if err != nil {
			return err
		}
		if newest.After(snap.Time) {
			slog.Debug("findings not recorded: the history holds newer data", "inventory", inventoryID, "snapshot", snap.Time, "newest", newest)
			ch.Stale = true
			return nil
		}
		stored, err := storedFindings(ctx, tx, inventoryID)
		if err != nil {
			return err
		}
		if err := saveDetails(ctx, tx, list); err != nil {
			return err
		}
		byKey := map[string]*storedFinding{}
		byID := map[string][]*storedFinding{} // package version and id → rows
		for i := range stored {
			r := &stored[i]
			byKey[r.key] = r
			for _, id := range r.ids {
				byID[r.pkg+"\x00"+id] = append(byID[r.pkg+"\x00"+id], r)
			}
		}
		var unique []findings.Finding
		listed := map[string]bool{}
		for _, f := range list {
			if key := f.Key(); !listed[key] {
				listed[key] = true
				unique = append(unique, f)
			}
		}
		replaced := map[string]bool{} // rows now listed under another id
		for _, f := range unique {
			key := f.Key()
			var prior []*storedFinding
			if r := byKey[key]; r != nil {
				prior = append(prior, r)
			}
			pkg := pkgVersion(f.Ecosystem, f.Package, f.Version)
			for _, id := range append([]string{f.ID}, f.Aliases...) {
				for _, r := range byID[pkg+"\x00"+id] {
					if slices.Contains(prior, r) {
						continue
					}
					prior = append(prior, r)
					if !listed[r.key] {
						replaced[r.key] = true
					}
				}
			}
			first, firstTime, open := snap.ID, snap.Time, false
			for _, r := range prior {
				if t := times[r.firstSeen]; t.Before(firstTime) {
					first, firstTime = r.firstSeen, t
				}
				open = open || !r.gone
			}
			reopened := len(prior) > 0 && !open
			switch {
			case open:
				ch.Kept++
			case reopened:
				ch.Reopened++
			default:
				ch.New++
				ch.Added = append(ch.Added, f)
			}
			if err := upsertFinding(ctx, tx, inventoryID, key, first, snap.ID, reopened, f); err != nil {
				return err
			}
		}
		for _, r := range stored {
			switch {
			case replaced[r.key]:
				if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE inventory_id = ? AND key = ?`, inventoryID, r.key); err != nil {
					return fmt.Errorf("remove finding replaced by another id: %w", err)
				}
			case !listed[r.key] && !r.gone:
				ch.Gone++
				if _, err := tx.ExecContext(ctx, `UPDATE findings SET gone_at = ? WHERE inventory_id = ? AND key = ?`, snap.ID, inventoryID, r.key); err != nil {
					return fmt.Errorf("mark finding gone: %w", err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO matched(inventory_id, snapshot_id, data_key) VALUES (?, ?, ?)`, inventoryID, snap.ID, DataKey(snap)); err != nil {
			return fmt.Errorf("record match of %s: %w", inventoryID, err)
		}
		return nil
	})
	return ch, err
}

// historyTimes returns the time of each snapshot in which findings of the
// inventory were first seen, and the newest time its history holds.
func historyTimes(ctx context.Context, tx *sql.Tx, inventoryID string) (first map[int64]time.Time, newest time.Time, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT s.id, s.time, u.first FROM snapshots s JOIN (
			SELECT first_seen AS id, 1 AS first FROM findings WHERE inventory_id = ?1
			UNION SELECT last_seen, 0 FROM findings WHERE inventory_id = ?1
			UNION SELECT gone_at, 0 FROM findings WHERE inventory_id = ?1
			UNION SELECT snapshot_id, 0 FROM matched WHERE inventory_id = ?1) u ON u.id = s.id`, inventoryID)
	if err != nil {
		return nil, newest, fmt.Errorf("read the snapshots of %s: %w", inventoryID, err)
	}
	defer closeRows(rows)
	first = map[int64]time.Time{}
	for rows.Next() {
		var id int64
		var raw string
		var isFirst bool
		if err := rows.Scan(&id, &raw, &isFirst); err != nil {
			return nil, newest, fmt.Errorf("scan snapshot: %w", err)
		}
		t, err := parseTime(raw)
		if err != nil {
			return nil, newest, err
		}
		if isFirst {
			first[id] = t
		}
		if t.After(newest) {
			newest = t
		}
	}
	if err := rows.Err(); err != nil {
		return nil, newest, fmt.Errorf("read the snapshots of %s: %w", inventoryID, err)
	}
	return first, newest, nil
}

// storedFindings reads every finding of an inventory in the history, open or
// marked gone.
func storedFindings(ctx context.Context, tx *sql.Tx, inventoryID string) ([]storedFinding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT key, ecosystem, package, version, vuln_id, aliases, first_seen, gone_at IS NOT NULL FROM findings WHERE inventory_id = ?`, inventoryID)
	if err != nil {
		return nil, fmt.Errorf("read findings of %s: %w", inventoryID, err)
	}
	defer closeRows(rows)
	var out []storedFinding
	for rows.Next() {
		var r storedFinding
		var eco, name, version, id, aliases string
		if err := rows.Scan(&r.key, &eco, &name, &version, &id, &aliases, &r.firstSeen, &r.gone); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		if err := json.Unmarshal([]byte(aliases), &r.ids); err != nil {
			return nil, fmt.Errorf("parse aliases of %s: %w", id, err)
		}
		r.pkg, r.ids = pkgVersion(eco, name, version), append(r.ids, id)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	return out, nil
}

// upsertFinding stores a finding first seen in snapshot first and seen in
// snapshot last; reopened records that it came back in last after it was
// marked gone.
func upsertFinding(ctx context.Context, tx *sql.Tx, inventoryID, key string, first, last int64, reopened bool, f findings.Finding) error {
	aliases, matchers, paths := jsonList(f.Aliases), jsonList(f.Matchers), jsonList(f.Paths)
	reopenedAt := sql.NullInt64{Int64: last, Valid: reopened}
	_, err := tx.ExecContext(ctx, `INSERT INTO findings(inventory_id, key, location, ecosystem, package, version, source_package, vuln_id, aliases, severity, severity_from, fixed_in, fix_state, advisory, matchers, data, reachability, shipped, kev, epss, paths, fix_date, no_distro_fix, fixed_upstream, fix_in_testing, fix_expected, fix_outlook, first_seen, last_seen, gone_at, reopened_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
		ON CONFLICT(inventory_id, key) DO UPDATE SET location = excluded.location, source_package = excluded.source_package, aliases = excluded.aliases,
			severity = excluded.severity, severity_from = excluded.severity_from, fixed_in = excluded.fixed_in, fix_state = excluded.fix_state, advisory = excluded.advisory, matchers = excluded.matchers,
			data = excluded.data, reachability = excluded.reachability, shipped = excluded.shipped, kev = excluded.kev, epss = excluded.epss, paths = excluded.paths,
			fix_date = excluded.fix_date, no_distro_fix = excluded.no_distro_fix, fixed_upstream = excluded.fixed_upstream,
			fix_in_testing = excluded.fix_in_testing, fix_expected = excluded.fix_expected, fix_outlook = excluded.fix_outlook, last_seen = excluded.last_seen, gone_at = NULL,
			first_seen = excluded.first_seen, reopened_at = coalesce(excluded.reopened_at, findings.reopened_at)`,
		inventoryID, key, f.Location, f.Ecosystem, f.Package, f.Version, f.SourcePackage, f.ID, aliases, int(f.Severity), f.SeverityFrom, f.FixedIn, f.FixState, f.Advisory,
		matchers, f.Data, f.Reachability, f.Shipped, f.KEV, f.EPSS, paths, formatTime(f.FixDate), f.NoDistroFix, f.FixedUpstream, f.FixInTesting, formatTime(f.FixExpected), f.FixOutlook, first, last, reopenedAt)
	if err != nil {
		return fmt.Errorf("save finding %s in %s: %w", f.ID, f.Package, err)
	}
	return nil
}

// saveDetails stores the vulnerability details of the findings, one row per
// id, as the newest data gave them. Findings of one id should carry the same
// details; where one lacks a field another has, the field is kept.
func saveDetails(ctx context.Context, tx *sql.Tx, list []findings.Finding) error {
	byID := map[string]findings.Details{}
	var ids []string
	for _, f := range list {
		d, ok := byID[f.ID]
		if !ok {
			ids = append(ids, f.ID)
		}
		d.Fill(f.Details)
		byID[f.ID] = d
	}
	for _, id := range ids {
		d := byID[id]
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO vulnerability_details(id, description, cvss, cvss_score, cvss_source, cwes, epss_percentile, kev_added, kev_due, ransomware, status, page)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, d.Description, d.CVSS, d.CVSSScore, d.CVSSSource, jsonList(d.CWEs), d.EPSSPercentile, formatTime(d.KEVAdded), formatTime(d.KEVDue), d.Ransomware, d.Status, d.Page)
		if err != nil {
			return fmt.Errorf("save details of %s: %w", id, err)
		}
	}
	return nil
}

func jsonList(s []string) string {
	if len(s) == 0 {
		return "[]"
	}
	data, err := json.Marshal(s)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// MatchedWith returns the data key each inventory was last matched with.
func (s *Store) MatchedWith(ctx context.Context) (map[string]string, error) {
	rows, err := s.local.QueryContext(ctx, `SELECT inventory_id, data_key FROM matched`)
	if err != nil {
		return nil, fmt.Errorf("read match state: %w", err)
	}
	defer closeRows(rows)
	out := map[string]string{}
	for rows.Next() {
		var id, key string
		if err := rows.Scan(&id, &key); err != nil {
			return nil, fmt.Errorf("scan match state: %w", err)
		}
		out[id] = key
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read match state: %w", err)
	}
	return out, nil
}

// History is a stored finding with the snapshots that saw it.
type History struct {
	findings.Finding
	FirstSeen int64
	LastSeen  int64
}

// OpenFindings returns the findings of the inventories that are still reported.
func (s *Store) OpenFindings(ctx context.Context, inventoryIDs []string) ([]History, error) {
	if len(inventoryIDs) == 0 {
		return nil, nil
	}
	args := make([]any, len(inventoryIDs))
	marks := make([]string, len(inventoryIDs))
	for i, id := range inventoryIDs {
		args[i], marks[i] = id, "?"
	}
	rows, err := s.local.QueryContext(ctx, `SELECT f.inventory_id, f.location, f.ecosystem, f.package, f.version, f.source_package, f.vuln_id, f.aliases, f.severity, f.severity_from, f.fixed_in, f.fix_state, f.advisory,
			f.matchers, f.data, f.reachability, f.shipped, f.kev, f.epss, f.paths, f.fix_date, f.no_distro_fix, f.fixed_upstream, f.fix_in_testing, f.fix_expected, f.fix_outlook, f.first_seen, f.last_seen,
			coalesce(v.description, ''), coalesce(v.cvss, ''), coalesce(v.cvss_score, 0), coalesce(v.cvss_source, ''), coalesce(v.cwes, '[]'),
			coalesce(v.epss_percentile, 0), coalesce(v.kev_added, ''), coalesce(v.kev_due, ''), coalesce(v.ransomware, 0), coalesce(v.status, ''), coalesce(v.page, '')
		FROM findings f LEFT JOIN vulnerability_details v ON v.id = f.vuln_id
		WHERE f.gone_at IS NULL AND f.inventory_id IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	defer closeRows(rows)
	var out []History
	for rows.Next() {
		var h History
		var aliases, matchers, paths, cwes, fixDate, fixExpected, kevAdded, kevDue string
		var sev int
		d := &h.Details
		if err := rows.Scan(&h.Inventory, &h.Location, &h.Ecosystem, &h.Package, &h.Version, &h.SourcePackage, &h.ID, &aliases, &sev, &h.SeverityFrom, &h.FixedIn, &h.FixState, &h.Advisory,
			&matchers, &h.Data, &h.Reachability, &h.Shipped, &h.KEV, &h.EPSS, &paths, &fixDate, &h.NoDistroFix, &h.FixedUpstream, &h.FixInTesting, &fixExpected, &h.FixOutlook, &h.FirstSeen, &h.LastSeen,
			&d.Description, &d.CVSS, &d.CVSSScore, &d.CVSSSource, &cwes, &d.EPSSPercentile, &kevAdded, &kevDue, &d.Ransomware, &d.Status, &d.Page); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		h.Severity = findings.Severity(sev)
		for _, l := range []struct {
			raw string
			dst *[]string
		}{{aliases, &h.Aliases}, {matchers, &h.Matchers}, {paths, &h.Paths}, {cwes, &d.CWEs}} {
			if err := json.Unmarshal([]byte(l.raw), l.dst); err != nil {
				return nil, fmt.Errorf("parse finding lists: %w", err)
			}
		}
		for _, t := range []struct {
			raw string
			dst *time.Time
		}{{fixDate, &h.FixDate}, {fixExpected, &h.FixExpected}, {kevAdded, &d.KEVAdded}, {kevDue, &d.KEVDue}} {
			v, err := parseTime(t.raw)
			if err != nil {
				return nil, err
			}
			*t.dst = v
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	return out, nil
}

// OldestMatch returns the time of the oldest snapshot the inventories were last
// matched with, and how many of them were never matched.
func (s *Store) OldestMatch(ctx context.Context, inventoryIDs []string) (time.Time, int, error) {
	var oldest time.Time
	never := 0
	for _, id := range inventoryIDs {
		var raw string
		err := s.local.QueryRowContext(ctx, `SELECT s.time FROM matched m JOIN snapshots s ON s.id = m.snapshot_id WHERE m.inventory_id = ?`, id).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			never++
			continue
		}
		if err != nil {
			return time.Time{}, 0, fmt.Errorf("read match time of %s: %w", id, err)
		}
		t, err := parseTime(raw)
		if err != nil {
			return time.Time{}, 0, err
		}
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	return oldest, never, nil
}
