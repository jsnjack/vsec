package fedora

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jsnjack/secscan/internal/diagnostics"
)

const schema = `
CREATE TABLE IF NOT EXISTS fedora_updates (
	alias         TEXT PRIMARY KEY,
	release       INTEGER NOT NULL,
	type          TEXT NOT NULL,
	severity      TEXT NOT NULL,
	date_pushed   TEXT NOT NULL,
	date_modified TEXT NOT NULL,
	title         TEXT NOT NULL,
	url           TEXT NOT NULL,
	notes         TEXT NOT NULL,
	bugs          TEXT NOT NULL,
	raw           TEXT NOT NULL,
	digest        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS fedora_updates_release ON fedora_updates(release);
CREATE TABLE IF NOT EXISTS fedora_builds (
	alias   TEXT NOT NULL REFERENCES fedora_updates(alias) ON DELETE CASCADE,
	nvr     TEXT NOT NULL,
	name    TEXT NOT NULL,
	epoch   INTEGER NOT NULL,
	version TEXT NOT NULL,
	rel     TEXT NOT NULL,
	PRIMARY KEY (alias, nvr)
);
CREATE INDEX IF NOT EXISTS fedora_builds_name ON fedora_builds(name);
CREATE TABLE IF NOT EXISTS fedora_cves (
	alias TEXT NOT NULL REFERENCES fedora_updates(alias) ON DELETE CASCADE,
	build TEXT NOT NULL,
	cve   TEXT NOT NULL,
	PRIMARY KEY (alias, build, cve)
);
CREATE TABLE IF NOT EXISTS fedora_sync (
	release        INTEGER PRIMARY KEY,
	synced_through TEXT NOT NULL,
	run_started    TEXT NOT NULL,
	run_since      TEXT NOT NULL,
	run_pages      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fedora_sync_pages (
	release INTEGER NOT NULL,
	page    INTEGER NOT NULL,
	PRIMARY KEY (release, page)
);
`

// Migrate creates the Fedora advisory store's tables in the shared database:
//
//   - fedora_updates: one row per kept Bodhi update, with its raw JSON;
//   - fedora_builds: the builds of each update;
//   - fedora_cves: the vulnerability ids attributed to each build, or to the whole
//     update when build is empty;
//   - fedora_sync and fedora_sync_pages: per release, the time the store is complete
//     through and the pages of the run in progress, so a cancelled sync resumes.
func Migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("create Fedora tables: %w", err)
	}
	return nil
}

// syncState is a release's row in fedora_sync.
type syncState struct {
	SyncedThrough time.Time // zero until the first sync completed
	RunStarted    time.Time // zero when no run is in progress
	RunSince      time.Time // pushed_since of the run in progress; zero for a full sync
	RunPages      int       // page count of the run in progress, 0 before page 1
}

func loadState(ctx context.Context, db *sql.DB, release int) (syncState, map[int]bool, error) {
	var st syncState
	var through, started, since string
	err := db.QueryRowContext(ctx, `SELECT synced_through, run_started, run_since, run_pages FROM fedora_sync WHERE release = ?`, release).
		Scan(&through, &started, &since, &st.RunPages)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, nil, fmt.Errorf("read Fedora %d sync state: %w", release, err)
	}
	st.SyncedThrough, st.RunStarted, st.RunSince = parseStored(through), parseStored(started), parseStored(since)
	done := map[int]bool{}
	rows, err := db.QueryContext(ctx, `SELECT page FROM fedora_sync_pages WHERE release = ?`, release)
	if err != nil {
		return st, nil, fmt.Errorf("read Fedora %d fetched pages: %w", release, err)
	}
	defer closeRows(ctx, rows)
	for rows.Next() {
		var page int
		if err := rows.Scan(&page); err != nil {
			return st, nil, fmt.Errorf("scan Fedora %d page: %w", release, err)
		}
		done[page] = true
	}
	if err := rows.Err(); err != nil {
		return st, nil, fmt.Errorf("read Fedora %d fetched pages: %w", release, err)
	}
	return st, done, nil
}

func saveState(ctx context.Context, tx *sql.Tx, release int, st syncState) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO fedora_sync(release, synced_through, run_started, run_since, run_pages) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(release) DO UPDATE SET synced_through = excluded.synced_through, run_started = excluded.run_started,
		run_since = excluded.run_since, run_pages = excluded.run_pages`,
		release, formatStored(st.SyncedThrough), formatStored(st.RunStarted), formatStored(st.RunSince), st.RunPages)
	if err != nil {
		return fmt.Errorf("save Fedora %d sync state: %w", release, err)
	}
	return nil
}

// pageStats counts what one page changed in the store.
type pageStats struct {
	Updates  int // new or modified kept updates
	Security int // of them, type security
	CVEs     map[string]bool
}

func (s *pageStats) add(o pageStats) {
	s.Updates += o.Updates
	s.Security += o.Security
	if s.CVEs == nil {
		s.CVEs = map[string]bool{}
	}
	for c := range o.CVEs {
		s.CVEs[c] = true
	}
}

// storeUpdates writes the kept updates of one page and reports what changed.
func storeUpdates(ctx context.Context, tx *sql.Tx, release int, updates []bodhiUpdate) (pageStats, error) {
	stats := pageStats{CVEs: map[string]bool{}}
	for _, u := range updates {
		builds, attrs, keep := attribute(u)
		if !keep || u.Alias == "" {
			continue
		}
		digest := updateDigest(u, builds, attrs)
		var old string
		err := tx.QueryRowContext(ctx, `SELECT digest FROM fedora_updates WHERE alias = ?`, u.Alias).Scan(&old)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return stats, fmt.Errorf("read update %s: %w", u.Alias, err)
		}
		if old == digest {
			continue
		}
		if err := writeUpdate(ctx, tx, release, u, builds, attrs, digest); err != nil {
			return stats, err
		}
		stats.Updates++
		if u.Type == "security" {
			stats.Security++
		}
		for _, a := range attrs {
			stats.CVEs[a.CVE] = true
		}
	}
	return stats, nil
}

func writeUpdate(ctx context.Context, tx *sql.Tx, release int, u bodhiUpdate, builds []build, attrs []attribution, digest string) error {
	for _, table := range []string{"fedora_cves", "fedora_builds"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE alias = ?`, u.Alias); err != nil {
			return fmt.Errorf("clear %s of %s: %w", table, u.Alias, err)
		}
	}
	bugs, err := json.Marshal(u.Bugs)
	if err != nil {
		return fmt.Errorf("encode bugs of %s: %w", u.Alias, err)
	}
	raw, err := stripComments(u.Raw)
	if err != nil {
		return fmt.Errorf("encode update %s: %w", u.Alias, err)
	}
	pushed := parseBodhiTime(u.DatePushed)
	if pushed.IsZero() {
		pushed = parseBodhiTime(u.DateStable)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO fedora_updates(alias, release, type, severity, date_pushed, date_modified, title, url, notes, bugs, raw, digest)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(alias) DO UPDATE SET release = excluded.release, type = excluded.type, severity = excluded.severity,
		date_pushed = excluded.date_pushed, date_modified = excluded.date_modified, title = excluded.title, url = excluded.url,
		notes = excluded.notes, bugs = excluded.bugs, raw = excluded.raw, digest = excluded.digest`,
		u.Alias, release, u.Type, u.Severity, formatStored(pushed), formatStored(parseBodhiTime(u.DateModified)),
		u.Title, u.URL, u.Notes, string(bugs), string(raw), digest)
	if err != nil {
		return fmt.Errorf("write update %s: %w", u.Alias, err)
	}
	for _, b := range builds {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fedora_builds(alias, nvr, name, epoch, version, rel) VALUES (?, ?, ?, ?, ?, ?)`,
			u.Alias, b.NVR, b.Name, b.EVR.Epoch, b.EVR.Version, b.EVR.Release); err != nil {
			return fmt.Errorf("write build %s of %s: %w", b.NVR, u.Alias, err)
		}
	}
	for _, a := range attrs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fedora_cves(alias, build, cve) VALUES (?, ?, ?)`, u.Alias, a.Build, a.CVE); err != nil {
			return fmt.Errorf("write %s of %s: %w", a.CVE, u.Alias, err)
		}
	}
	return nil
}

// updateDigest identifies the stored content of an update, so a page fetched again
// changes nothing unless Bodhi changed the update.
func updateDigest(u bodhiUpdate, builds []build, attrs []attribution) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode([]any{u.Alias, u.Type, u.Severity, u.Title, u.Notes, u.DatePushed, u.DateModified, u.Bugs, builds, attrs}); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "hash update", "update", u.Alias, "error", err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// stripComments drops the comment thread, which is most of an update's size and
// says nothing about what it fixes.
func stripComments(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return []byte("{}"), nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode raw update: %w", err)
	}
	delete(m, "comments")
	out, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode raw update: %w", err)
	}
	return out, nil
}

// storeVersion is a short digest of every stored update of a release.
func storeVersion(ctx context.Context, db *sql.DB, release int) (string, time.Time, error) {
	rows, err := db.QueryContext(ctx, `SELECT alias, digest, date_pushed FROM fedora_updates WHERE release = ? ORDER BY alias`, release)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("read Fedora %d updates: %w", release, err)
	}
	defer closeRows(ctx, rows)
	h := sha256.New()
	var newest time.Time
	for rows.Next() {
		var alias, digest, pushed string
		if err := rows.Scan(&alias, &digest, &pushed); err != nil {
			return "", time.Time{}, fmt.Errorf("scan Fedora %d update: %w", release, err)
		}
		h.Write([]byte(alias + "\x00" + digest + "\n"))
		if t := parseStored(pushed); t.After(newest) {
			newest = t
		}
	}
	if err := rows.Err(); err != nil {
		return "", time.Time{}, fmt.Errorf("read Fedora %d updates: %w", release, err)
	}
	return hex.EncodeToString(h.Sum(nil))[:12], newest, nil
}

func formatStored(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func parseStored(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func closeRows(ctx context.Context, rows *sql.Rows) {
	if err := rows.Close(); err != nil {
		slog.Log(ctx, diagnostics.TraceLevel, "close rows", "error", err)
	}
}
