package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"
)

// SourceState is the state of one data source in a snapshot.
type SourceState struct {
	Name      string
	CheckedAt time.Time // last successful check
	DataTime  time.Time // time of the data itself
	Version   string    // checksum or build id of the data
	Changed   bool      // whether the run that made the snapshot changed it
	Error     string    // the error of the run, when it failed; the data is older
}

// Snapshot is the state of all data sources after one `update`.
type Snapshot struct {
	ID      int64 // in vsec.db, which the findings history refers to
	Time    time.Time
	Version string // version of the vsec that ran the update
	Sources []SourceState
	// MatchedBy is the version of the vsec that matches against the
	// snapshot, set when a command opens it for matching. It is part of the
	// data key, not stored with the snapshot.
	MatchedBy string
}

// Source returns the state of the named source, or nil.
func (s *Snapshot) Source(name string) *SourceState {
	if s == nil {
		return nil
	}
	for i := range s.Sources {
		if s.Sources[i].Name == name {
			return &s.Sources[i]
		}
	}
	return nil
}

// RecordSnapshot stores snap in both databases and sets its ID. vsec.db gets
// it first, so a snapshot that vulnerabilities.db has and vsec.db lacks was
// made on another machine.
func (s *Store) RecordSnapshot(ctx context.Context, snap *Snapshot) error {
	sort.Slice(snap.Sources, func(i, j int) bool { return snap.Sources[i].Name < snap.Sources[j].Name })
	if err := s.keepSnapshot(ctx, snap); err != nil {
		return err
	}
	return inTx(ctx, s.data, func(tx *sql.Tx) error {
		_, err := insertSnapshot(ctx, tx, snap)
		return err
	})
}

// keepSnapshot adds snap to vsec.db, unless it is there already, and sets its ID.
func (s *Store) keepSnapshot(ctx context.Context, snap *Snapshot) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		id, found, err := findSnapshot(ctx, tx, snap)
		if err == nil && !found {
			id, err = insertSnapshot(ctx, tx, snap)
		}
		if err != nil {
			return err
		}
		snap.ID = id
		return nil
	})
}

func insertSnapshot(ctx context.Context, tx *sql.Tx, snap *Snapshot) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO snapshots(time, version) VALUES (?, ?)`, formatTime(snap.Time), snap.Version)
	if err != nil {
		return 0, fmt.Errorf("insert snapshot: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read snapshot id: %w", err)
	}
	for _, src := range snap.Sources {
		if _, err := tx.ExecContext(ctx, `INSERT INTO snapshot_sources(snapshot_id, name, checked_at, data_time, version, changed, error) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			id, src.Name, formatTime(src.CheckedAt), formatTime(src.DataTime), src.Version, src.Changed, src.Error); err != nil {
			return 0, fmt.Errorf("insert snapshot source %s: %w", src.Name, err)
		}
	}
	return id, nil
}

// queryer is a *sql.DB or a *sql.Tx.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// findSnapshot returns the id a database gives snap: the snapshot of the same
// time, which is stored to the nanosecond, and vsec version.
func findSnapshot(ctx context.Context, db queryer, snap *Snapshot) (id int64, found bool, err error) {
	err = db.QueryRowContext(ctx, `SELECT id FROM snapshots WHERE time = ? AND version = ?`, formatTime(snap.Time), snap.Version).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("find snapshot: %w", err)
	}
	return id, true, nil
}

// LatestSnapshot returns the newest snapshot of the vulnerability data, or nil
// when it was never updated. One made on another machine is first made this
// machine's own (adopt).
func (s *Store) LatestSnapshot(ctx context.Context) (*Snapshot, error) {
	var id int64
	err := s.data.QueryRowContext(ctx, `SELECT id FROM snapshots ORDER BY id DESC LIMIT 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find latest snapshot: %w", err)
	}
	snap, err := readSnapshot(ctx, s.data, id)
	if err != nil {
		return nil, err
	}
	local, found, err := findSnapshot(ctx, s.local, snap)
	if err != nil {
		return nil, err
	}
	if !found {
		return snap, s.adopt(ctx, snap)
	}
	snap.ID = local
	return snap, nil
}

// adopt makes the newest snapshot of a vulnerabilities.db that was copied
// from another machine this machine's own, and sets its ID. A source whose
// data did not come with the file counts as never updated, so the next scan
// updates it first. vulnerabilities.db is written before vsec.db: stopped in
// between, the next command adopts it again.
func (s *Store) adopt(ctx context.Context, snap *Snapshot) error {
	dataID := snap.ID
	for i, src := range snap.Sources {
		if s.opts.Holds == nil {
			break
		}
		holds, err := s.opts.Holds(ctx, s, src)
		if err != nil {
			return err
		}
		if holds {
			continue
		}
		slog.Debug("data copied from another machine lacks a source", "source", src.Name, "version", src.Version)
		snap.Sources[i] = SourceState{Name: src.Name}
		if _, err := s.data.ExecContext(ctx, `UPDATE snapshot_sources SET checked_at = '', data_time = '', version = '', changed = 0, error = '' WHERE snapshot_id = ? AND name = ?`, dataID, src.Name); err != nil {
			return fmt.Errorf("mark %s as never updated: %w", src.Name, err)
		}
	}
	return s.keepSnapshot(ctx, snap)
}

// Snapshot returns the snapshot of vsec.db with the given id.
func (s *Store) Snapshot(ctx context.Context, id int64) (*Snapshot, error) {
	return readSnapshot(ctx, s.local, id)
}

func readSnapshot(ctx context.Context, db *sql.DB, id int64) (*Snapshot, error) {
	snap := &Snapshot{ID: id}
	var at string
	if err := db.QueryRowContext(ctx, `SELECT time, version FROM snapshots WHERE id = ?`, id).Scan(&at, &snap.Version); err != nil {
		return nil, fmt.Errorf("read snapshot %d: %w", id, err)
	}
	t, err := parseTime(at)
	if err != nil {
		return nil, err
	}
	snap.Time = t
	rows, err := db.QueryContext(ctx, `SELECT name, checked_at, data_time, version, changed, error FROM snapshot_sources WHERE snapshot_id = ? ORDER BY name`, id)
	if err != nil {
		return nil, fmt.Errorf("read snapshot %d sources: %w", id, err)
	}
	defer closeRows(rows)
	for rows.Next() {
		var src SourceState
		var checked, data string
		if err := rows.Scan(&src.Name, &checked, &data, &src.Version, &src.Changed, &src.Error); err != nil {
			return nil, fmt.Errorf("scan snapshot source: %w", err)
		}
		if src.CheckedAt, err = parseTime(checked); err != nil {
			return nil, err
		}
		if src.DataTime, err = parseTime(data); err != nil {
			return nil, err
		}
		snap.Sources = append(snap.Sources, src)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read snapshot sources: %w", err)
	}
	return snap, nil
}

// WantFedora records a Fedora release that a scan needed and found no data for, so
// the next `update` syncs it.
func (s *Store) WantFedora(ctx context.Context, release int) error {
	if _, err := s.local.ExecContext(ctx, `INSERT OR IGNORE INTO wanted_fedora(release) VALUES (?)`, release); err != nil {
		return fmt.Errorf("record wanted Fedora %d: %w", release, err)
	}
	return nil
}

// WantedFedora lists the Fedora releases that saved inventories or scans need.
func (s *Store) WantedFedora(ctx context.Context) ([]int, error) {
	rows, err := s.local.QueryContext(ctx, `SELECT release FROM wanted_fedora UNION SELECT CAST(substr(distro, 8) AS INTEGER) FROM inventories WHERE distro LIKE 'fedora:%' ORDER BY 1`)
	if err != nil {
		return nil, fmt.Errorf("list wanted Fedora releases: %w", err)
	}
	defer closeRows(rows)
	var out []int
	for rows.Next() {
		var r int
		if err := rows.Scan(&r); err != nil {
			return nil, fmt.Errorf("scan Fedora release: %w", err)
		}
		if r > 0 {
			out = append(out, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read wanted Fedora releases: %w", err)
	}
	return out, nil
}

// MetFedora records the source packages of the Fedora RPMs a scan met on day,
// so that the next `update` reads their tracker bugs.
func (s *Store) MetFedora(ctx context.Context, names []string, day time.Time) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for _, n := range names {
			if _, err := tx.ExecContext(ctx, `INSERT INTO fedora_components(name, seen) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET seen = max(seen, excluded.seen)`, n, day.UTC().Format(time.DateOnly)); err != nil {
				return fmt.Errorf("record Fedora component %s: %w", n, err)
			}
		}
		return nil
	})
}

// FedoraComponents returns the Fedora source packages scans on this machine
// met since cutoff, each with the day it was last met, as MetFedora stored it.
func (s *Store) FedoraComponents(ctx context.Context, cutoff time.Time) (map[string]string, error) {
	rows, err := s.local.QueryContext(ctx, `SELECT name, seen FROM fedora_components WHERE seen >= ?`, cutoff.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, fmt.Errorf("list Fedora components: %w", err)
	}
	defer closeRows(rows)
	out := map[string]string{}
	for rows.Next() {
		var name, seen string
		if err := rows.Scan(&name, &seen); err != nil {
			return nil, fmt.Errorf("scan Fedora component: %w", err)
		}
		out[name] = seen
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list Fedora components: %w", err)
	}
	return out, nil
}
