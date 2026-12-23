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
	"strconv"
	"time"

	"github.com/jsnjack/vsec/internal/diagnostics"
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
	run_since      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fedora_sync_done (
	release INTEGER NOT NULL,
	part    TEXT NOT NULL,
	page    INTEGER NOT NULL,
	PRIMARY KEY (release, part, page)
);
CREATE TABLE IF NOT EXISTS fedora_sync_candidates (
	release INTEGER NOT NULL,
	alias   TEXT NOT NULL,
	PRIMARY KEY (release, alias)
);
CREATE TABLE IF NOT EXISTS fedora_sync_seen (
	release INTEGER NOT NULL,
	part    TEXT NOT NULL,
	alias   TEXT NOT NULL,
	PRIMARY KEY (release, part, alias)
);
CREATE TABLE IF NOT EXISTS fedora_meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fedora_trackers (
	bug       INTEGER NOT NULL,
	component TEXT NOT NULL,
	cve       TEXT NOT NULL,
	scope     TEXT NOT NULL,
	PRIMARY KEY (bug, cve)
);
CREATE INDEX IF NOT EXISTS fedora_trackers_component ON fedora_trackers(component);
CREATE TABLE IF NOT EXISTS fedora_testing (
	alias        TEXT NOT NULL,
	release      INTEGER NOT NULL,
	build        TEXT NOT NULL,
	name         TEXT NOT NULL,
	epoch        INTEGER NOT NULL,
	version      TEXT NOT NULL,
	rel          TEXT NOT NULL,
	cve          TEXT NOT NULL,
	severity     TEXT NOT NULL,
	tied         INTEGER NOT NULL,
	entered      TEXT NOT NULL,
	queued       INTEGER NOT NULL,
	stable_days  INTEGER NOT NULL,
	votes        INTEGER NOT NULL,
	votes_needed INTEGER NOT NULL,
	PRIMARY KEY (alias, build, cve)
);
CREATE TABLE IF NOT EXISTS fedora_components (
	name TEXT PRIMARY KEY,
	seen TEXT NOT NULL
);
DROP TABLE IF EXISTS fedora_sync_pages;
`

// attributionVersion identifies the rules of attribute: how ids are tied to
// builds and which updates are kept. Raise it when they change, so Migrate
// recomputes the stored updates with the new rules.
const attributionVersion = 1

// attributionKey is attributionVersion's key in fedora_meta.
const attributionKey = "attribution"

// Migrate creates the Fedora advisory store's tables in vulnerabilities.db:
//
//   - fedora_updates: one row per kept Bodhi update, with its raw JSON;
//   - fedora_builds: the builds of each update;
//   - fedora_cves: the vulnerability ids attributed to each build, or to the whole
//     update when build is empty;
//   - fedora_sync, fedora_sync_done, fedora_sync_candidates and fedora_sync_seen:
//     per release, the time the store is complete through, the pages the run in
//     progress has read, the updates it still has to fetch and every update its
//     pages listed, so a cancelled sync resumes and a run can tell that it missed
//     an update;
//   - fedora_meta: the attribution version the stored builds and ids were
//     computed with. When it differs from attributionVersion, Migrate computes
//     them again from each update's raw JSON;
//   - fedora_trackers: Red Hat Bugzilla's open tracker bugs of the Fedora
//     components in fedora_components, one row per CVE, with the releases
//     each covers: "all" or a release number (TrackerSource);
//   - fedora_testing: the updates Fedora has not pushed to stable yet, one row
//     per build and CVE it names, replaced by every sync. They fix nothing for
//     a user of the release, so they stay out of fedora_updates;
//   - fedora_components: the source packages that scans of Fedora RPMs met,
//     with the day they were last met: the components TrackerSource reads. It
//     adds those of vsec.db, where scans record them (store.MetFedora).
//
// Version 0.3 kept the pages of a run in fedora_sync_pages and their count in
// fedora_sync.run_pages; a run it left is resumed from its start.
func Migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("create Fedora tables: %w", err)
	}
	var old int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('fedora_sync') WHERE name = 'run_pages'`).Scan(&old); err != nil {
		return fmt.Errorf("read Fedora sync columns: %w", err)
	}
	if old > 0 {
		if _, err := db.ExecContext(ctx, `ALTER TABLE fedora_sync DROP COLUMN run_pages`); err != nil {
			return fmt.Errorf("drop fedora_sync.run_pages: %w", err)
		}
	}
	current, err := storedAttribution(ctx, db)
	if err != nil || current {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Fedora attribution transaction: %w", err)
	}
	if err := reattribute(ctx, tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			slog.Debug("roll back Fedora attribution", "error", rbErr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Fedora attribution: %w", err)
	}
	return nil
}

// queryRower is a *sql.DB or a *sql.Tx.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// storedAttribution reports whether the stored updates were attributed with
// attributionVersion.
func storedAttribution(ctx context.Context, db queryRower) (bool, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM fedora_meta WHERE key = ?`, attributionKey).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("read Fedora attribution version: %w", err)
	}
	return v == strconv.Itoa(attributionVersion), nil
}

// reattribute computes the builds and ids of every stored update again from its
// raw JSON, removes the updates the keep rule no longer keeps, and records
// attributionVersion. Updates that an earlier rule did not keep were never
// stored; they arrive when Bodhi changes them.
func reattribute(ctx context.Context, tx *sql.Tx) error {
	// Another vsec may have done it while this one waited for the transaction.
	current, err := storedAttribution(ctx, tx)
	if err != nil || current {
		return err
	}
	aliases, err := storedAliases(ctx, tx)
	if err != nil {
		return err
	}
	changed, dropped := 0, 0
	for _, alias := range aliases {
		var release int
		var raw, digest string
		if err := tx.QueryRowContext(ctx, `SELECT release, raw, digest FROM fedora_updates WHERE alias = ?`, alias).Scan(&release, &raw, &digest); err != nil {
			return fmt.Errorf("read update %s: %w", alias, err)
		}
		var u bodhiUpdate
		if err := json.Unmarshal([]byte(raw), &u); err != nil {
			return fmt.Errorf("decode stored update %s: %w", alias, err)
		}
		if u.Alias != alias {
			slog.Debug("keep Fedora update whose raw JSON is not the update", "update", alias)
			continue
		}
		u.Raw = json.RawMessage(raw)
		builds, attrs, keep := attribute(u)
		if !keep {
			for _, table := range []string{"fedora_cves", "fedora_builds", "fedora_updates"} {
				if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE alias = ?`, alias); err != nil {
					return fmt.Errorf("remove update %s from %s: %w", alias, table, err)
				}
			}
			dropped++
			continue
		}
		if d := updateDigest(u, builds, attrs); d != digest {
			if err := writeUpdate(ctx, tx, release, u, builds, attrs, d); err != nil {
				return err
			}
			changed++
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fedora_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		attributionKey, strconv.Itoa(attributionVersion)); err != nil {
		return fmt.Errorf("record Fedora attribution version: %w", err)
	}
	slog.Debug("attributed stored Fedora updates again", "version", attributionVersion, "updates", len(aliases), "changed", changed, "dropped", dropped)
	return nil
}

func storedAliases(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT alias FROM fedora_updates ORDER BY alias`)
	if err != nil {
		return nil, fmt.Errorf("list stored Fedora updates: %w", err)
	}
	defer closeRows(ctx, rows)
	var out []string
	for rows.Next() {
		var alias string
		if err := rows.Scan(&alias); err != nil {
			return nil, fmt.Errorf("scan stored Fedora update: %w", err)
		}
		out = append(out, alias)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list stored Fedora updates: %w", err)
	}
	return out, nil
}

// syncState is a release's row in fedora_sync.
type syncState struct {
	SyncedThrough time.Time // zero until the first sync completed
	RunStarted    time.Time // zero when no run is in progress
	RunSince      time.Time // pushed_since of the run in progress; zero for a first sync
}

// fetchedPages holds the pages the run in progress has read, by part name.
type fetchedPages map[string]map[int]bool

func loadState(ctx context.Context, db *sql.DB, release int) (syncState, fetchedPages, error) {
	var st syncState
	var through, started, since string
	err := db.QueryRowContext(ctx, `SELECT synced_through, run_started, run_since FROM fedora_sync WHERE release = ?`, release).
		Scan(&through, &started, &since)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, nil, fmt.Errorf("read Fedora %d sync state: %w", release, err)
	}
	st.SyncedThrough, st.RunStarted, st.RunSince = parseStored(through), parseStored(started), parseStored(since)
	done := fetchedPages{}
	rows, err := db.QueryContext(ctx, `SELECT part, page FROM fedora_sync_done WHERE release = ?`, release)
	if err != nil {
		return st, nil, fmt.Errorf("read Fedora %d fetched pages: %w", release, err)
	}
	defer closeRows(ctx, rows)
	for rows.Next() {
		var part string
		var page int
		if err := rows.Scan(&part, &page); err != nil {
			return st, nil, fmt.Errorf("scan Fedora %d page: %w", release, err)
		}
		if done[part] == nil {
			done[part] = map[int]bool{}
		}
		done[part][page] = true
	}
	if err := rows.Err(); err != nil {
		return st, nil, fmt.Errorf("read Fedora %d fetched pages: %w", release, err)
	}
	return st, done, nil
}

func saveState(ctx context.Context, tx *sql.Tx, release int, st syncState) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO fedora_sync(release, synced_through, run_started, run_since) VALUES (?, ?, ?, ?)
		ON CONFLICT(release) DO UPDATE SET synced_through = excluded.synced_through, run_started = excluded.run_started,
		run_since = excluded.run_since`,
		release, formatStored(st.SyncedThrough), formatStored(st.RunStarted), formatStored(st.RunSince))
	if err != nil {
		return fmt.Errorf("save Fedora %d sync state: %w", release, err)
	}
	return nil
}

// clearRun removes what a run in progress has recorded: the pages it read, the
// updates it still had to fetch and the updates its pages listed.
func clearRun(ctx context.Context, tx *sql.Tx, release int) error {
	for _, table := range []string{"fedora_sync_done", "fedora_sync_candidates", "fedora_sync_seen"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE release = ?`, release); err != nil {
			return fmt.Errorf("clear %s of Fedora %d: %w", table, release, err)
		}
	}
	return nil
}

// seenCounts returns how many updates the pages of the run in progress listed, by
// part name.
func seenCounts(ctx context.Context, db *sql.DB, release int) (map[string]int, error) {
	rows, err := db.QueryContext(ctx, `SELECT part, COUNT(*) FROM fedora_sync_seen WHERE release = ? GROUP BY part`, release)
	if err != nil {
		return nil, fmt.Errorf("count Fedora %d updates read: %w", release, err)
	}
	defer closeRows(ctx, rows)
	out := map[string]int{}
	for rows.Next() {
		var part string
		var n int
		if err := rows.Scan(&part, &n); err != nil {
			return nil, fmt.Errorf("scan Fedora %d updates read: %w", release, err)
		}
		out[part] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count Fedora %d updates read: %w", release, err)
	}
	return out, nil
}

// candidates returns the updates the feed found that are not stored yet.
func candidates(ctx context.Context, db *sql.DB, release int) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT alias FROM fedora_sync_candidates c WHERE release = ?
		AND NOT EXISTS (SELECT 1 FROM fedora_updates u WHERE u.alias = c.alias) ORDER BY alias`, release)
	if err != nil {
		return nil, fmt.Errorf("read Fedora %d updates to fetch: %w", release, err)
	}
	defer closeRows(ctx, rows)
	var out []string
	for rows.Next() {
		var alias string
		if err := rows.Scan(&alias); err != nil {
			return nil, fmt.Errorf("scan Fedora %d update to fetch: %w", release, err)
		}
		out = append(out, alias)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Fedora %d updates to fetch: %w", release, err)
	}
	return out, nil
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

// storeVersion is a short digest of every stored update of a release, those
// in testing included.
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
	testing, err := testingVersion(ctx, db, release)
	if err != nil {
		return "", time.Time{}, err
	}
	h.Write([]byte(testing))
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
