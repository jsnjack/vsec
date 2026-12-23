// Package store keeps vsec's local SQLite database: data snapshots, the index of
// saved inventories and releases, and the findings history. Other packages, such as
// the Fedora advisory store, add their own tables to the same database.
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

// Store is the open database.
type Store struct {
	db   *sql.DB
	path string
}

const schema = `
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
CREATE TABLE IF NOT EXISTS vulnerabilities (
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
CREATE TABLE IF NOT EXISTS package_releases (
	ecosystem  TEXT NOT NULL,
	package    TEXT NOT NULL,
	stable     TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	PRIMARY KEY (ecosystem, package)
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

// CacheDir returns ~/.cache/vsec, honouring XDG_CACHE_HOME.
func CacheDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("find cache directory: %w", err)
	}
	return filepath.Join(dir, "vsec"), nil
}

// How long Open and every statement wait for another vsec that holds the
// database, and how often Open tries again.
const (
	busyTimeout = 30 * time.Second
	busyPoll    = 50 * time.Millisecond
)

// Open opens or creates the database at path and brings its schema up to date.
// When several vsecs create it at once, SQLite answers some of them "database
// is locked" at once, whatever busy_timeout says, because switching a new
// database to WAL does not wait for the others. Open tries again then.
func Open(ctx context.Context, path string) (*Store, error) {
	deadline := time.Now().Add(busyTimeout)
	for {
		st, err := open(ctx, path)
		if !isBusy(err) || time.Now().After(deadline) {
			return st, err
		}
		slog.Log(ctx, diagnostics.TraceLevel, "store is busy; opening it again", "path", path, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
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

func open(ctx context.Context, path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create store directory: %w", err)
	}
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
	if _, err := db.ExecContext(ctx, schema); err != nil {
		closeErr := db.Close()
		return nil, errors.Join(fmt.Errorf("create store schema in %s: %w", path, err), closeErr)
	}
	st := &Store{db: db, path: path}
	if err := st.addColumns(ctx); err != nil {
		closeErr := db.Close()
		return nil, errors.Join(fmt.Errorf("update store schema in %s: %w", path, err), closeErr)
	}
	return st, nil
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
	{"vulnerabilities", "page", "TEXT NOT NULL DEFAULT ''"},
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

// DB returns the database for packages that keep their own tables in it.
func (s *Store) DB() *sql.DB { return s.db }

// Path returns the database file.
func (s *Store) Path() string { return s.path }

// Close closes the database.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close store: %w", err)
	}
	return nil
}

// Tx runs fn in one transaction and commits it when fn returns nil.
func (s *Store) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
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
