package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO inventories(id, kind, product, commit_id, digest, refs, distro, path, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inv.ID, inv.Kind, inv.Product, inv.Commit, inv.Digest, string(refs), inv.Distro, inv.Path, formatTime(inv.Created)); err != nil {
		return fmt.Errorf("save inventory %s: %w", inv.ID, err)
	}
	return nil
}

// Inventories lists every saved inventory.
func (s *Store) Inventories(ctx context.Context) ([]Inventory, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, product, commit_id, digest, refs, distro, path, created_at FROM inventories ORDER BY id`)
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
}

// SaveRelease adds or refreshes a release in the index.
func (s *Store) SaveRelease(ctx context.Context, r Release) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO releases(product, release, commit_id, scanned_at) VALUES (?, ?, ?, ?)
			ON CONFLICT(product, release) DO UPDATE SET scanned_at = excluded.scanned_at`, r.Product, r.Release, r.Commit, formatTime(r.Scanned)); err != nil {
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
	var scanned string
	err := s.db.QueryRowContext(ctx, `SELECT commit_id, scanned_at FROM releases WHERE product = ? AND release = ?`, product, release).Scan(&r.Commit, &scanned)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read release %s %s: %w", product, release, err)
	}
	if r.Scanned, err = parseTime(scanned); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT name, inventory_id FROM release_inventories WHERE product = ? AND release = ?`, product, release)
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

// Releases lists the saved releases of every product, oldest first.
func (s *Store) Releases(ctx context.Context) ([]Release, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product, release FROM releases ORDER BY product, scanned_at`)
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

// DataKey identifies the data of a snapshot: the version of every source. Two
// snapshots with the same key give the same matches.
func DataKey(snap *Snapshot) string {
	if snap == nil {
		return ""
	}
	var parts []string
	for _, src := range snap.Sources {
		parts = append(parts, src.Name+"="+src.Version)
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:8])
}

// Change counts what one matching run changed in an inventory's history.
type Change struct {
	New  int // findings seen for the first time
	Gone int // findings no longer reported
	Kept int // findings seen before and again now

	Added []findings.Finding // the new findings
}

// RecordFindings stores the findings of one inventory matched against a snapshot:
// new findings get it as first seen, findings still present as last seen, and
// findings no longer reported are marked gone.
func (s *Store) RecordFindings(ctx context.Context, inventoryID string, snap *Snapshot, list []findings.Finding) (Change, error) {
	var ch Change
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		existing := map[string]bool{}
		rows, err := tx.QueryContext(ctx, `SELECT key FROM findings WHERE inventory_id = ? AND gone_at IS NULL`, inventoryID)
		if err != nil {
			return fmt.Errorf("read findings of %s: %w", inventoryID, err)
		}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				closeRows(rows)
				return fmt.Errorf("scan finding: %w", err)
			}
			existing[k] = true
		}
		err = rows.Err()
		closeRows(rows)
		if err != nil {
			return fmt.Errorf("read findings: %w", err)
		}
		if err := saveDetails(ctx, tx, list); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, f := range list {
			key := f.Key()
			if seen[key] {
				continue
			}
			seen[key] = true
			if existing[key] {
				ch.Kept++
			} else {
				ch.New++
				ch.Added = append(ch.Added, f)
			}
			if err := upsertFinding(ctx, tx, inventoryID, key, snap.ID, f); err != nil {
				return err
			}
		}
		for key := range existing {
			if seen[key] {
				continue
			}
			ch.Gone++
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET gone_at = ? WHERE inventory_id = ? AND key = ?`, snap.ID, inventoryID, key); err != nil {
				return fmt.Errorf("mark finding gone: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO matched(inventory_id, snapshot_id, data_key) VALUES (?, ?, ?)`, inventoryID, snap.ID, DataKey(snap)); err != nil {
			return fmt.Errorf("record match of %s: %w", inventoryID, err)
		}
		return nil
	})
	return ch, err
}

func upsertFinding(ctx context.Context, tx *sql.Tx, inventoryID, key string, snapshot int64, f findings.Finding) error {
	aliases, matchers, paths := jsonList(f.Aliases), jsonList(f.Matchers), jsonList(f.Paths)
	_, err := tx.ExecContext(ctx, `INSERT INTO findings(inventory_id, key, location, ecosystem, package, version, source_package, vuln_id, aliases, severity, severity_from, fixed_in, fix_state, advisory, matchers, data, reachability, shipped, kev, epss, paths, fix_date, first_seen, last_seen, gone_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
		ON CONFLICT(inventory_id, key) DO UPDATE SET location = excluded.location, source_package = excluded.source_package, aliases = excluded.aliases,
			severity = excluded.severity, severity_from = excluded.severity_from, fixed_in = excluded.fixed_in, fix_state = excluded.fix_state, advisory = excluded.advisory, matchers = excluded.matchers,
			data = excluded.data, reachability = excluded.reachability, shipped = excluded.shipped, kev = excluded.kev, epss = excluded.epss, paths = excluded.paths,
			fix_date = excluded.fix_date, last_seen = excluded.last_seen, gone_at = NULL,
			first_seen = CASE WHEN findings.gone_at IS NULL THEN findings.first_seen ELSE excluded.first_seen END`,
		inventoryID, key, f.Location, f.Ecosystem, f.Package, f.Version, f.SourcePackage, f.ID, aliases, int(f.Severity), f.SeverityFrom, f.FixedIn, f.FixState, f.Advisory,
		matchers, f.Data, f.Reachability, f.Shipped, f.KEV, f.EPSS, paths, formatTime(f.FixDate), snapshot, snapshot)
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
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO vulnerabilities(id, description, cvss, cvss_score, cvss_source, cwes, epss_percentile, kev_added, kev_due, ransomware, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, d.Description, d.CVSS, d.CVSSScore, d.CVSSSource, jsonList(d.CWEs), d.EPSSPercentile, formatTime(d.KEVAdded), formatTime(d.KEVDue), d.Ransomware, d.Status)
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
	rows, err := s.db.QueryContext(ctx, `SELECT inventory_id, data_key FROM matched`)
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
	rows, err := s.db.QueryContext(ctx, `SELECT f.inventory_id, f.location, f.ecosystem, f.package, f.version, f.source_package, f.vuln_id, f.aliases, f.severity, f.severity_from, f.fixed_in, f.fix_state, f.advisory,
			f.matchers, f.data, f.reachability, f.shipped, f.kev, f.epss, f.paths, f.fix_date, f.first_seen, f.last_seen,
			coalesce(v.description, ''), coalesce(v.cvss, ''), coalesce(v.cvss_score, 0), coalesce(v.cvss_source, ''), coalesce(v.cwes, '[]'),
			coalesce(v.epss_percentile, 0), coalesce(v.kev_added, ''), coalesce(v.kev_due, ''), coalesce(v.ransomware, 0), coalesce(v.status, '')
		FROM findings f LEFT JOIN vulnerabilities v ON v.id = f.vuln_id
		WHERE f.gone_at IS NULL AND f.inventory_id IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	defer closeRows(rows)
	var out []History
	for rows.Next() {
		var h History
		var aliases, matchers, paths, cwes, fixDate, kevAdded, kevDue string
		var sev int
		d := &h.Details
		if err := rows.Scan(&h.Inventory, &h.Location, &h.Ecosystem, &h.Package, &h.Version, &h.SourcePackage, &h.ID, &aliases, &sev, &h.SeverityFrom, &h.FixedIn, &h.FixState, &h.Advisory,
			&matchers, &h.Data, &h.Reachability, &h.Shipped, &h.KEV, &h.EPSS, &paths, &fixDate, &h.FirstSeen, &h.LastSeen,
			&d.Description, &d.CVSS, &d.CVSSScore, &d.CVSSSource, &cwes, &d.EPSSPercentile, &kevAdded, &kevDue, &d.Ransomware, &d.Status); err != nil {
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
		}{{fixDate, &h.FixDate}, {kevAdded, &d.KEVAdded}, {kevDue, &d.KEVDue}} {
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
		err := s.db.QueryRowContext(ctx, `SELECT s.time FROM matched m JOIN snapshots s ON s.id = m.snapshot_id WHERE m.inventory_id = ?`, id).Scan(&raw)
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
