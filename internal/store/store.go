// Package store keeps vsec's two SQLite databases, side by side in one
// directory. vsec.db holds what only this machine knows: the index of saved
// inventories and releases, the findings history and the snapshots it refers
// to. vulnerabilities.db holds vulnerability data that can be downloaded again
// and copied to another machine; other packages, such as the Fedora advisory
// store, add their own tables to it.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/jsnjack/vsec/internal/diagnostics"

	// The pure-Go SQLite driver that Grype links. modernc.org/sqlite registers the
	// same driver name, so importing it too panics at start.
	"github.com/glebarez/go-sqlite"
)

// DataFile is the vulnerability database's file name, beside vsec.db.
const DataFile = "vulnerabilities.db"

// Store is the two open databases.
type Store struct {
	local *sql.DB // vsec.db
	data  *sql.DB // vulnerabilities.db
	path  string  // of vsec.db
	opts  Options
}

// Options are what a command gives OpenWith.
type Options struct {
	// Notify gets a line to show when opening has to wait for another vsec or
	// has moved an older store; nil shows nothing.
	Notify func(line string)
	// Holds reports whether this machine holds the data that a source's state
	// describes, for a vulnerabilities.db copied from another machine: the
	// Grype and Go databases are files of their own. nil means it does.
	Holds func(ctx context.Context, st *Store, src SourceState) (bool, error)
}

// snapshotSchema is in both databases. Each numbers its own snapshots; one
// snapshot is the same in both by its time and version.
const snapshotSchema = `
CREATE TABLE IF NOT EXISTS snapshots (
	id      INTEGER PRIMARY KEY,
	time    TEXT NOT NULL,
	version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshot_sources (
	snapshot_id INTEGER NOT NULL REFERENCES snapshots(id),
	name        TEXT NOT NULL,
	checked_at  TEXT NOT NULL,
	data_time   TEXT NOT NULL,
	version     TEXT NOT NULL,
	changed     INTEGER NOT NULL,
	error       TEXT NOT NULL,
	PRIMARY KEY (snapshot_id, name)
);
`

const dataSchema = `
CREATE TABLE IF NOT EXISTS package_releases (
	ecosystem  TEXT NOT NULL,
	package    TEXT NOT NULL,
	stable     TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	PRIMARY KEY (ecosystem, package)
);
`

const localSchema = `
CREATE TABLE IF NOT EXISTS inventories (
	id         TEXT PRIMARY KEY,
	kind       TEXT NOT NULL,
	product    TEXT NOT NULL,
	commit_id  TEXT NOT NULL,
	digest     TEXT NOT NULL,
	refs       TEXT NOT NULL,
	distro     TEXT NOT NULL,
	path       TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS releases (
	product    TEXT NOT NULL,
	release    TEXT NOT NULL,
	commit_id  TEXT NOT NULL,
	scanned_at TEXT NOT NULL,
	policy     TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (product, release)
);
CREATE TABLE IF NOT EXISTS release_inventories (
	product      TEXT NOT NULL,
	release      TEXT NOT NULL,
	name         TEXT NOT NULL,
	inventory_id TEXT NOT NULL REFERENCES inventories(id),
	PRIMARY KEY (product, release, name)
);
CREATE TABLE IF NOT EXISTS findings (
	inventory_id   TEXT NOT NULL REFERENCES inventories(id),
	key            TEXT NOT NULL,
	location       TEXT NOT NULL,
	ecosystem      TEXT NOT NULL,
	package        TEXT NOT NULL,
	version        TEXT NOT NULL,
	source_package TEXT NOT NULL,
	vuln_id        TEXT NOT NULL,
	aliases        TEXT NOT NULL,
	severity       INTEGER NOT NULL,
	fixed_in       TEXT NOT NULL,
	fix_state      TEXT NOT NULL,
	advisory       TEXT NOT NULL,
	matchers       TEXT NOT NULL,
	data           TEXT NOT NULL,
	reachability   TEXT NOT NULL,
	shipped        INTEGER NOT NULL,
	kev            INTEGER NOT NULL,
	epss           REAL NOT NULL,
	paths          TEXT NOT NULL,
	fix_date       TEXT NOT NULL DEFAULT '',
	severity_from  TEXT NOT NULL DEFAULT '',
	no_distro_fix  TEXT NOT NULL DEFAULT '',
	fixed_upstream TEXT NOT NULL DEFAULT '',
	fix_in_testing TEXT NOT NULL DEFAULT '',
	fix_expected   TEXT NOT NULL DEFAULT '',
	fix_outlook    TEXT NOT NULL DEFAULT '',
	first_seen     INTEGER NOT NULL REFERENCES snapshots(id),
	last_seen      INTEGER NOT NULL REFERENCES snapshots(id),
	gone_at        INTEGER REFERENCES snapshots(id),
	reopened_at    INTEGER REFERENCES snapshots(id),
	PRIMARY KEY (inventory_id, key)
);
CREATE INDEX IF NOT EXISTS findings_vuln ON findings(vuln_id);
CREATE TABLE IF NOT EXISTS vulnerability_details (
	id              TEXT PRIMARY KEY,
	description     TEXT NOT NULL,
	cvss            TEXT NOT NULL,
	cvss_score      REAL NOT NULL,
	cvss_source     TEXT NOT NULL,
	cwes            TEXT NOT NULL,
	epss_percentile REAL NOT NULL,
	kev_added       TEXT NOT NULL,
	kev_due         TEXT NOT NULL,
	ransomware      INTEGER NOT NULL,
	status          TEXT NOT NULL,
	page            TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS matched (
	inventory_id TEXT PRIMARY KEY REFERENCES inventories(id),
	snapshot_id  INTEGER NOT NULL REFERENCES snapshots(id),
	data_key     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS wanted_fedora (
	release INTEGER PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS fedora_components (
	name TEXT PRIMARY KEY,
	seen TEXT NOT NULL
);
`

// DefaultPath returns ~/.local/share/vsec/vsec.db, honouring XDG_DATA_HOME.
func DefaultPath() (string, error) {
	dir, err := DataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "vsec.db"), nil
}

// DataDir returns ~/.local/share/vsec, honouring XDG_DATA_HOME.
func DataDir() (string, error) {
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		return filepath.Join(dir, "vsec"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "vsec"), nil
}

// UpdateLock is the lock file, beside the databases, that lets one vsec at a
// time update the vulnerability data or split an older store.
const UpdateLock = "update.lock"

// CacheDir returns ~/.cache/vsec, honouring XDG_CACHE_HOME.
func CacheDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("find cache directory: %w", err)
	}
	return filepath.Join(dir, "vsec"), nil
}

// How long opening a database and every statement wait for another vsec that
// holds it, and how often opening tries again.
const (
	busyTimeout = 30 * time.Second
	busyPoll    = 50 * time.Millisecond
)

// Open opens or creates the store whose vsec.db is at path, as OpenWith does
// without options.
func Open(ctx context.Context, path string) (*Store, error) {
	return OpenWith(ctx, path, Options{})
}

// OpenWith opens or creates vsec.db at path and vulnerabilities.db beside it,
// and brings their schemas up to date. A vsec.db from before the two were
// separate is split first (split).
func OpenWith(ctx context.Context, path string, opts Options) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create store directory: %w", err)
	}
	st := &Store{path: path, opts: opts}
	var err error
	if st.local, err = openFile(path); err != nil {
		return nil, err
	}
	if st.data, err = openFile(st.dataPath()); err != nil {
		return nil, errors.Join(err, st.local.Close())
	}
	if err := st.prepare(ctx); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	return st, nil
}

func (s *Store) prepare(ctx context.Context) error {
	if err := retryBusy(ctx, func() error {
		_, err := s.data.ExecContext(ctx, snapshotSchema+dataSchema)
		return err
	}); err != nil {
		return fmt.Errorf("create schema in %s: %w", s.dataPath(), err)
	}
	if err := s.split(ctx); err != nil {
		return err
	}
	if err := retryBusy(ctx, func() error {
		if _, err := s.local.ExecContext(ctx, snapshotSchema+localSchema); err != nil {
			return err
		}
		return s.addColumns(ctx)
	}); err != nil {
		return fmt.Errorf("update schema in %s: %w", s.path, err)
	}
	return nil
}

func openFile(path string) (*sql.DB, error) {
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds()))
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("open store %s: %w", path, err)
	}
	return db, nil
}

// retryBusy runs fn again while another vsec holds the database, for up to
// busyTimeout. When several vsecs create a database at once, SQLite answers
// some of them "database is locked" at once, whatever busy_timeout says,
// because switching a new database to WAL does not wait for the others.
func retryBusy(ctx context.Context, fn func() error) error {
	deadline := time.Now().Add(busyTimeout)
	for {
		err := fn()
		if !isBusy(err) || time.Now().After(deadline) {
			return err
		}
		slog.Log(ctx, diagnostics.TraceLevel, "store is busy; trying again", "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(busyPoll):
		}
	}
}

// isBusy reports whether err is SQLite's SQLITE_BUSY, extended codes included.
func isBusy(err error) bool {
	const sqliteBusy = 5
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqliteBusy
}

// addedColumns are columns added to tables after their first release. A store
// created before gets them when it is opened; CREATE TABLE has them already.
var addedColumns = []struct{ table, column, definition string }{
	{"findings", "fix_date", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "severity_from", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "reopened_at", "INTEGER REFERENCES snapshots(id)"},
	{"findings", "no_distro_fix", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "fixed_upstream", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "fix_in_testing", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "fix_expected", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "fix_outlook", "TEXT NOT NULL DEFAULT ''"},
	{"vulnerability_details", "page", "TEXT NOT NULL DEFAULT ''"},
	{"releases", "policy", "TEXT NOT NULL DEFAULT ''"},
}

// addColumns adds the columns an older store lacks, in one transaction, so two
// commands opening the same old store do not both add them.
func (s *Store) addColumns(ctx context.Context) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for _, c := range addedColumns {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
				return fmt.Errorf("read columns of %s: %w", c.table, err)
			}
			if n > 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+c.table+` ADD COLUMN `+c.column+` `+c.definition); err != nil {
				return fmt.Errorf("add %s.%s: %w", c.table, c.column, err)
			}
		}
		return nil
	})
}

// DataDB returns the vulnerability database, for packages that keep their own
// tables in it.
func (s *Store) DataDB() *sql.DB { return s.data }

func (s *Store) dataPath() string { return filepath.Join(filepath.Dir(s.path), DataFile) }

// Close closes both databases.
func (s *Store) Close() error {
	if err := errors.Join(s.data.Close(), s.local.Close()); err != nil {
		return fmt.Errorf("close store: %w", err)
	}
	return nil
}

// Tx runs fn in one transaction of vsec.db and commits it when fn returns nil.
func (s *Store) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	return inTx(ctx, s.local, fn)
}

// beginner is a *sql.DB or a *sql.Conn.
type beginner interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

func inTx(ctx context.Context, db beginner, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			slog.Debug("roll back transaction", "error", rbErr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse time %q: %w", s, err)
	}
	return t, nil
}

func closeRows(rows *sql.Rows) {
	if err := rows.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close rows", "error", err)
	}
}
