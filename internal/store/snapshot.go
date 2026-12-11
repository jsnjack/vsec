package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	ID      int64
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

// RecordSnapshot stores snap and sets its ID.
func (s *Store) RecordSnapshot(ctx context.Context, snap *Snapshot) error {
	sort.Slice(snap.Sources, func(i, j int) bool { return snap.Sources[i].Name < snap.Sources[j].Name })
	return s.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO snapshots(time, version) VALUES (?, ?)`, formatTime(snap.Time), snap.Version)
		if err != nil {
			return fmt.Errorf("insert snapshot: %w", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("read snapshot id: %w", err)
		}
		for _, src := range snap.Sources {
			if _, err := tx.ExecContext(ctx, `INSERT INTO snapshot_sources(snapshot_id, name, checked_at, data_time, version, changed, error) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				id, src.Name, formatTime(src.CheckedAt), formatTime(src.DataTime), src.Version, src.Changed, src.Error); err != nil {
				return fmt.Errorf("insert snapshot source %s: %w", src.Name, err)
			}
		}
		snap.ID = id
		return nil
	})
}

// LatestSnapshot returns the newest snapshot, or nil when `update` never ran.
func (s *Store) LatestSnapshot(ctx context.Context) (*Snapshot, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM snapshots ORDER BY id DESC LIMIT 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find latest snapshot: %w", err)
	}
	return s.Snapshot(ctx, id)
}

// Snapshot returns the snapshot with the given id.
func (s *Store) Snapshot(ctx context.Context, id int64) (*Snapshot, error) {
	snap := &Snapshot{ID: id}
	var at string
	if err := s.db.QueryRowContext(ctx, `SELECT time, version FROM snapshots WHERE id = ?`, id).Scan(&at, &snap.Version); err != nil {
		return nil, fmt.Errorf("read snapshot %d: %w", id, err)
	}
	t, err := parseTime(at)
	if err != nil {
		return nil, err
	}
	snap.Time = t
	rows, err := s.db.QueryContext(ctx, `SELECT name, checked_at, data_time, version, changed, error FROM snapshot_sources WHERE snapshot_id = ? ORDER BY name`, id)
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
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO wanted_fedora(release) VALUES (?)`, release); err != nil {
		return fmt.Errorf("record wanted Fedora %d: %w", release, err)
	}
	return nil
}

// WantedFedora lists the Fedora releases that saved inventories or scans need.
func (s *Store) WantedFedora(ctx context.Context) ([]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT release FROM wanted_fedora UNION SELECT CAST(substr(distro, 8) AS INTEGER) FROM inventories WHERE distro LIKE 'fedora:%' ORDER BY 1`)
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
