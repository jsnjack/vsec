package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
)

// movedTables are the tables of vsec.db that split moves to
// vulnerabilities.db, each after the tables it refers to. A table that a
// newer vsec adds to vulnerabilities.db never was in vsec.db, so this list
// does not grow.
var movedTables = []string{
	"fedora_updates", "fedora_builds", "fedora_cves",
	"fedora_sync", "fedora_sync_done", "fedora_sync_candidates", "fedora_sync_seen", "fedora_sync_pages",
	"fedora_meta", "fedora_trackers", "fedora_testing", "package_releases",
}

// sharedTables are copied and stay in vsec.db too: scans write the one there,
// and `update` merges it into the copy.
var sharedTables = []string{"fedora_components"}

// guardView is the view that stops a vsec from before the split, which would
// read no Fedora data in vsec.db and mark its findings as gone. Such a vsec
// reads the columns of its table "vulnerabilities" when it opens the store;
// the view selects from a table that does not exist, whose name is the message
// SQLite's error then ends with.
const guardView = `CREATE VIEW IF NOT EXISTS vulnerabilities AS SELECT * FROM "a newer vsec changed this file; upgrade this vsec"`

// split moves the vulnerability data out of a vsec.db that still holds it,
// once, and marks vsec.db with guardView. The history stays where it is.
//
// The data is copied and flushed to disk before vsec.db loses it, so split
// can stop anywhere and the next command starts it again. The update lock
// keeps other vsecs from splitting, and older ones from updating, meanwhile.
func (s *Store) split(ctx context.Context) error {
	old, err := s.needsSplit(ctx)
	if err != nil || !old {
		return err
	}
	unlock, err := Lock(ctx, filepath.Join(filepath.Dir(s.path), UpdateLock), func() {
		s.notify("Waiting for another vsec that is updating or moving the vulnerability data")
	})
	if err != nil {
		return err
	}
	defer unlock()
	// Another vsec may have split it while this one waited.
	if old, err = s.needsSplit(ctx); err != nil || !old {
		return err
	}
	var moved bool
	if err := retryBusy(ctx, func() error {
		moved, err = s.copyData(ctx)
		return err
	}); err != nil {
		return fmt.Errorf("copy the vulnerability data from %s to %s: %w", s.path, s.dataPath(), err)
	}
	if err := retryBusy(ctx, func() error { return s.dropMoved(ctx) }); err != nil {
		return fmt.Errorf("remove the moved vulnerability data from %s: %w", s.path, err)
	}
	if !moved {
		return nil
	}
	s.notify("Moved the vulnerability data from " + s.path + " to " + s.dataPath() + "; the findings history stays where it was")
	// The moved tables leave most of the file empty. SQLite uses that space
	// again, so a file that cannot shrink now is only larger.
	if _, err := s.local.ExecContext(ctx, `VACUUM`); err != nil {
		slog.Debug("cannot shrink the store", "path", s.path, "error", err)
	}
	return nil
}

func (s *Store) notify(line string) {
	if s.opts.Notify != nil {
		s.opts.Notify(line)
	}
}

// needsSplit reports whether vsec.db is from before the split. A new one gets
// guardView at once.
func (s *Store) needsSplit(ctx context.Context) (bool, error) {
	var guarded, tables int
	err := retryBusy(ctx, func() error {
		err := s.local.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE type = 'view' AND name = 'vulnerabilities'), count(*) FILTER (WHERE type = 'table') FROM sqlite_master`).Scan(&guarded, &tables)
		if err == nil && guarded == 0 && tables == 0 {
			_, err = s.local.ExecContext(ctx, guardView)
		}
		return err
	})
	if err != nil {
		return false, fmt.Errorf("read schema of %s: %w", s.path, err)
	}
	return guarded == 0 && tables > 0, nil
}

// copyData copies movedTables, sharedTables and the newest snapshot from
// vsec.db to vulnerabilities.db in one transaction. It reports whether vsec.db
// has any of movedTables. A vulnerabilities.db that already holds data keeps
// it: an earlier split copied it, or it came from another machine.
func (s *Store) copyData(ctx context.Context) (moved bool, err error) {
	conn, err := s.data.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	if _, err := conn.ExecContext(ctx, `ATTACH DATABASE ? AS old`, s.path); err != nil {
		return false, err
	}
	defer func() {
		_, derr := conn.ExecContext(context.WithoutCancel(ctx), `DETACH DATABASE old`)
		err = errors.Join(err, derr)
	}()
	// A commit must be on disk before vsec.db loses the data. The pooled
	// connection goes back to the usual setting after it.
	if _, err := conn.ExecContext(ctx, `PRAGMA main.synchronous = FULL`); err != nil {
		return false, err
	}
	defer func() {
		_, perr := conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA main.synchronous = NORMAL`)
		err = errors.Join(err, perr)
	}()
	err = inTx(ctx, conn, func(tx *sql.Tx) error {
		moved, err = copyTables(ctx, tx)
		return err
	})
	return moved, err
}

func copyTables(ctx context.Context, tx *sql.Tx) (moved bool, err error) {
	defs := map[string]string{}
	tables := slices.Concat(movedTables, sharedTables)
	for _, t := range tables {
		var def string
		err := tx.QueryRowContext(ctx, `SELECT sql FROM old.sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&def)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("read table %s: %w", t, err)
		}
		defs[t] = def
	}
	for _, t := range movedTables {
		moved = moved || defs[t] != ""
	}
	holds, err := holdsData(ctx, tx)
	if err != nil || holds {
		return moved, err
	}
	// Tables of an empty vulnerabilities.db go first, referring ones before
	// those they refer to.
	for i := len(tables) - 1; i >= 0; i-- {
		if t := tables[i]; defs[t] != "" {
			if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS main.`+t); err != nil {
				return false, fmt.Errorf("replace table %s: %w", t, err)
			}
		}
	}
	for _, t := range tables {
		if defs[t] == "" {
			continue
		}
		// The statement names no database, so it creates the table in main.
		if _, err := tx.ExecContext(ctx, defs[t]); err != nil {
			return false, fmt.Errorf("create table %s: %w", t, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.`+t+` SELECT * FROM old.`+t); err != nil {
			return false, fmt.Errorf("copy table %s: %w", t, err)
		}
	}
	return moved, copyNewestSnapshot(ctx, tx)
}

// holdsData reports whether vulnerabilities.db has a snapshot or a Fedora
// update.
func holdsData(ctx context.Context, tx *sql.Tx) (bool, error) {
	for _, t := range []string{"snapshots", "fedora_updates"} {
		var exists, rows int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&exists); err != nil {
			return false, fmt.Errorf("find table %s: %w", t, err)
		}
		if exists == 0 {
			continue
		}
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.`+t+`)`).Scan(&rows); err != nil {
			return false, fmt.Errorf("read table %s: %w", t, err)
		}
		if rows > 0 {
			return true, nil
		}
	}
	return false, nil
}

func copyNewestSnapshot(ctx context.Context, tx *sql.Tx) error {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM old.sqlite_master WHERE type = 'table' AND name = 'snapshot_sources'`).Scan(&exists); err != nil {
		return fmt.Errorf("find snapshots: %w", err)
	}
	if exists == 0 {
		return nil
	}
	for _, q := range []string{
		`INSERT INTO main.snapshots(id, time, version) SELECT id, time, version FROM old.snapshots ORDER BY id DESC LIMIT 1`,
		`INSERT INTO main.snapshot_sources(snapshot_id, name, checked_at, data_time, version, changed, error)
			SELECT snapshot_id, name, checked_at, data_time, version, changed, error FROM old.snapshot_sources WHERE snapshot_id = (SELECT max(id) FROM old.snapshots)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("copy the newest snapshot: %w", err)
		}
	}
	return nil
}

// dropMoved removes movedTables from vsec.db, gives its table
// "vulnerabilities" the name it has now, and adds guardView, in one
// transaction.
func (s *Store) dropMoved(ctx context.Context) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for i := len(movedTables) - 1; i >= 0; i-- {
			if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS `+movedTables[i]); err != nil {
				return fmt.Errorf("drop table %s: %w", movedTables[i], err)
			}
		}
		var details int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vulnerabilities'`).Scan(&details); err != nil {
			return fmt.Errorf("find table vulnerabilities: %w", err)
		}
		if details > 0 {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE vulnerabilities RENAME TO vulnerability_details`); err != nil {
				return fmt.Errorf("rename table vulnerabilities: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, guardView); err != nil {
			return fmt.Errorf("add the guard against older versions: %w", err)
		}
		return nil
	})
}
