package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

// oldSchema is what v0.15.10 ran each time it opened vsec.db, shortened to
// the columns the tests use; oldFedoraSchema is what fedora.Migrate added.
const oldSchema = `
CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, time TEXT NOT NULL, version TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshot_sources (snapshot_id INTEGER NOT NULL REFERENCES snapshots(id), name TEXT NOT NULL, checked_at TEXT NOT NULL,
	data_time TEXT NOT NULL, version TEXT NOT NULL, changed INTEGER NOT NULL, error TEXT NOT NULL, PRIMARY KEY (snapshot_id, name));
CREATE TABLE IF NOT EXISTS inventories (id TEXT PRIMARY KEY, kind TEXT NOT NULL, product TEXT NOT NULL, commit_id TEXT NOT NULL, digest TEXT NOT NULL,
	refs TEXT NOT NULL, distro TEXT NOT NULL, path TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (inventory_id TEXT NOT NULL REFERENCES inventories(id), key TEXT NOT NULL, location TEXT NOT NULL, ecosystem TEXT NOT NULL,
	package TEXT NOT NULL, version TEXT NOT NULL, source_package TEXT NOT NULL, vuln_id TEXT NOT NULL, aliases TEXT NOT NULL, severity INTEGER NOT NULL,
	fixed_in TEXT NOT NULL, fix_state TEXT NOT NULL, advisory TEXT NOT NULL, matchers TEXT NOT NULL, data TEXT NOT NULL, reachability TEXT NOT NULL,
	shipped INTEGER NOT NULL, kev INTEGER NOT NULL, epss REAL NOT NULL, paths TEXT NOT NULL, first_seen INTEGER NOT NULL REFERENCES snapshots(id),
	last_seen INTEGER NOT NULL REFERENCES snapshots(id), gone_at INTEGER REFERENCES snapshots(id), PRIMARY KEY (inventory_id, key));
CREATE INDEX IF NOT EXISTS findings_vuln ON findings(vuln_id);
CREATE TABLE IF NOT EXISTS vulnerabilities (id TEXT PRIMARY KEY, description TEXT NOT NULL, cvss TEXT NOT NULL, cvss_score REAL NOT NULL, cvss_source TEXT NOT NULL,
	cwes TEXT NOT NULL, epss_percentile REAL NOT NULL, kev_added TEXT NOT NULL, kev_due TEXT NOT NULL, ransomware INTEGER NOT NULL, status TEXT NOT NULL,
	page TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS matched (inventory_id TEXT PRIMARY KEY REFERENCES inventories(id), snapshot_id INTEGER NOT NULL REFERENCES snapshots(id), data_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS package_releases (ecosystem TEXT NOT NULL, package TEXT NOT NULL, stable TEXT NOT NULL, checked_at TEXT NOT NULL, PRIMARY KEY (ecosystem, package));
`

const oldFedoraSchema = `
CREATE TABLE fedora_updates (alias TEXT PRIMARY KEY, release INTEGER NOT NULL);
CREATE TABLE fedora_builds (alias TEXT NOT NULL REFERENCES fedora_updates(alias) ON DELETE CASCADE, nvr TEXT NOT NULL, PRIMARY KEY (alias, nvr));
CREATE TABLE fedora_components (name TEXT PRIMARY KEY, seen TEXT NOT NULL);
`

// The snapshots of the old store: the second is the newest.
var oldTimes = []string{"2026-12-01T00:00:00Z", "2026-12-02T00:00:00.123456789Z"}

// oldStore writes a vsec.db of v0.15.10 with data and history into dir.
func oldStore(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "vsec.db")
	db, err := openFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		oldSchema, oldFedoraSchema,
		`INSERT INTO snapshots VALUES (1, '` + oldTimes[0] + `', 'v0.15.9'), (2, '` + oldTimes[1] + `', 'v0.15.10')`,
		`INSERT INTO snapshot_sources VALUES (1, 'grype-db', '', '', 'g1', 1, ''), (2, 'grype-db', '` + oldTimes[1] + `', '', 'g2', 1, '')`,
		`INSERT INTO inventories VALUES ('image:sha256:aa', 'image', '', '', 'sha256:aa', '[]', 'fedora:44', '', '')`,
		`INSERT INTO findings VALUES ('image:sha256:aa', 'k1', 'web', 'npm', 'lodash', '4.17.20', '', 'CVE-1', '[]', 3, '', '', '', '[]', '', '', 1, 0, 0, '[]', 1, 2, NULL),
			('image:sha256:aa', 'k2', 'web', 'npm', 'lodash', '4.17.20', '', 'CVE-2', '[]', 3, '', '', '', '[]', '', '', 1, 0, 0, '[]', 1, 1, 2)`,
		`INSERT INTO vulnerabilities(id, description, cvss, cvss_score, cvss_source, cwes, epss_percentile, kev_added, kev_due, ransomware, status) VALUES ('CVE-1', 'text', '', 0, '', '[]', 0, '', '', 0, '')`,
		`INSERT INTO matched VALUES ('image:sha256:aa', 2, 'key')`,
		`INSERT INTO package_releases VALUES ('npm', 'lodash', '[]', '')`,
		`INSERT INTO fedora_updates VALUES ('FEDORA-1', 44)`,
		`INSERT INTO fedora_builds VALUES ('FEDORA-1', 'curl-1-1.fc44')`,
		`INSERT INTO fedora_components VALUES ('curl', '2026-12-01')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%v: %s", err, q)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func dump(t *testing.T, db *sql.DB, table string) string {
	t.Helper()
	rows, err := db.Query(`SELECT * FROM ` + table + ` ORDER BY 1, 2`)
	if err != nil {
		t.Fatalf("%s: %v", table, err)
	}
	defer closeRows(rows)
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for rows.Next() {
		row, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range row {
			ptrs[i] = &row[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&out, row...)
	}
	return out.String()
}

func tables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	return strings.Fields(dump(t, db, `(SELECT name, '' FROM sqlite_master WHERE type = 'table')`))
}

// checkSplit fails unless the store at path is split with its data and
// history whole.
func checkSplit(t *testing.T, path string) {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, table := range []string{"fedora_updates", "fedora_builds", "package_releases"} {
		if slices.Contains(tables(t, st.local), table) {
			t.Errorf("vsec.db still has %s", table)
		}
		if dump(t, st.data, table) == "" {
			t.Errorf("vulnerabilities.db has no rows in %s", table)
		}
	}
	for _, db := range []*sql.DB{st.local, st.data} {
		if got := dump(t, db, "fedora_components"); got != "curl 2026-12-01\n" {
			t.Errorf("components %q, want curl in both files", got)
		}
	}
	if got := dump(t, st.local, `(SELECT vuln_id || ' ' || first_seen || ' ' || last_seen, gone_at FROM findings)`); got != "CVE-1 1 2 <nil>\nCVE-2 1 1 2\n" {
		t.Errorf("history %q", got)
	}
	open, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
	if err != nil || len(open) != 1 || open[0].Details.Description != "text" {
		t.Errorf("open findings %+v, %v; want CVE-1 with its description", open, err)
	}
	snap, err := st.LatestSnapshot(ctx)
	if err != nil || snap == nil || snap.ID != 2 || snap.Source("grype-db").Version != "g2" {
		t.Errorf("newest snapshot %+v, %v; want 2 with its sources", snap, err)
	}
	if got := dump(t, st.local, `(SELECT count(*), '' FROM snapshots)`); got != "2 \n" {
		t.Errorf("%q snapshots in vsec.db, want the 2 it had", got)
	}
}

// Opening a vsec.db from before the split moves the vulnerability data and
// leaves the history as it was, also when an earlier try was stopped after it
// copied the data, and when several vsecs start at once.
func TestSplit(t *testing.T) {
	t.Run("once", func(t *testing.T) {
		path := oldStore(t, t.TempDir())
		var lines []string
		st, err := OpenWith(t.Context(), path, Options{Notify: func(l string) { lines = append(lines, l) }})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		want := []string{"Moved the vulnerability data from " + path + " to " + st.dataPath() + "; the findings history stays where it was"}
		if !slices.Equal(lines, want) {
			t.Errorf("lines %q, want %q", lines, want)
		}
		checkSplit(t, path)
	})
	t.Run("stopped after the copy", func(t *testing.T) {
		path := oldStore(t, t.TempDir())
		st := unsplit(t, path)
		if moved, err := st.copyData(t.Context()); err != nil || !moved {
			t.Fatalf("copy = %v, %v", moved, err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		checkSplit(t, path)
	})
	t.Run("cancelled during the copy", func(t *testing.T) {
		path := oldStore(t, t.TempDir())
		st := unsplit(t, path)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := st.copyData(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("copy = %v, want cancelled", err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		checkSplit(t, path)
	})
	t.Run("several at once", func(t *testing.T) {
		for range 10 {
			path := oldStore(t, t.TempDir())
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					st, err := Open(context.Background(), path)
					if err != nil {
						t.Errorf("open: %v", err)
						return
					}
					if err := st.Close(); err != nil {
						t.Errorf("close: %v", err)
					}
				})
			}
			wg.Wait()
			checkSplit(t, path)
		}
	})
}

// unsplit opens the databases as OpenWith does before it splits them.
func unsplit(t *testing.T, path string) *Store {
	t.Helper()
	st := &Store{path: path}
	var err error
	if st.local, err = openFile(path); err != nil {
		t.Fatal(err)
	}
	if st.data, err = openFile(st.dataPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.data.Exec(snapshotSchema + dataSchema); err != nil {
		t.Fatal(err)
	}
	return st
}

// A split waits for an older vsec that is updating, and says so.
func TestSplitWaitsForUpdate(t *testing.T) {
	path := oldStore(t, t.TempDir())
	unlock, err := Lock(t.Context(), filepath.Join(filepath.Dir(path), UpdateLock), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*lockPoll)
	defer cancel()
	var lines []string
	_, err = OpenWith(ctx, path, Options{Notify: func(l string) { lines = append(lines, l) }})
	unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("open = %v, want it to wait", err)
	}
	if want := []string{"Waiting for another vsec that is updating or moving the vulnerability data"}; !slices.Equal(lines, want) {
		t.Errorf("lines %q, want %q", lines, want)
	}
	checkSplit(t, path)
}

// An older vsec must not work on a split store: it would find no Fedora data
// and mark its findings as gone.
func TestOlderVersionRefuses(t *testing.T) {
	for _, old := range []bool{true, false} {
		dir := t.TempDir()
		path := filepath.Join(dir, "vsec.db")
		if old {
			oldStore(t, dir)
		}
		st, err := Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		// What v0.15.10 does when it opens the store.
		_, err = st.local.Exec(oldSchema)
		if err == nil {
			var n int
			err = st.local.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, "vulnerabilities", "page").Scan(&n)
		}
		if err == nil || !strings.Contains(err.Error(), "a newer vsec changed this file; upgrade this vsec") {
			t.Errorf("an older vsec opens a store (split %v): %v", old, err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A vulnerabilities.db copied from another machine works with the history of
// this one and without any: its snapshots get ids of their own here, and a
// source whose data did not come along counts as never updated.
func TestCopiedData(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	source := func(version string, at time.Time) []SourceState {
		return []SourceState{{Name: "fedora-44", CheckedAt: at, Version: version}, {Name: "grype-db", CheckedAt: at, Version: version}}
	}
	other := filepath.Join(t.TempDir(), "vsec.db")
	st, err := Open(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	// Its only snapshot has id 1, as the first one of this machine has.
	if err := st.RecordSnapshot(ctx, &Snapshot{Time: base, Version: "v1", Sources: source("theirs", base)}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	copied, err := os.ReadFile(filepath.Join(filepath.Dir(other), DataFile))
	if err != nil {
		t.Fatal(err)
	}
	holds := func(_ context.Context, _ *Store, src SourceState) (bool, error) { return src.Name != "grype-db", nil }

	tests := []struct {
		name      string
		own       []time.Duration // this machine's snapshots, from base
		wantStale bool
		wantFirst time.Duration
	}{
		{"without a history", nil, false, 0},
		{"after this machine's data", []time.Duration{-2 * time.Hour}, false, -2 * time.Hour},
		{"older than this machine's data", []time.Duration{-2 * time.Hour, time.Hour}, true, -2 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vsec.db")
			st, err := Open(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image"}); err != nil {
				t.Fatal(err)
			}
			for _, d := range tt.own {
				snap := &Snapshot{Time: base.Add(d), Version: "v1", Sources: source("ours", base.Add(d))}
				if err := st.RecordSnapshot(ctx, snap); err != nil {
					t.Fatal(err)
				}
				if _, err := st.RecordFindings(ctx, "image:sha256:aa", snap, []findings.Finding{finding("CVE-1")}); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), DataFile), copied, 0o600); err != nil {
				t.Fatal(err)
			}

			if st, err = OpenWith(ctx, path, Options{Holds: holds}); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := st.Close(); err != nil {
					t.Error(err)
				}
			}()
			for range 2 { // the second read finds the snapshot known
				snap, err := st.LatestSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if want := int64(len(tt.own) + 1); snap.ID != want || !snap.Time.Equal(base) {
					t.Errorf("snapshot %d of %s, want %d of %s", snap.ID, snap.Time, want, base)
				}
				if src := snap.Source("grype-db"); !src.CheckedAt.IsZero() || src.Version != "" {
					t.Errorf("grype-db %+v, want it never updated", src)
				}
				if src := snap.Source("fedora-44"); src.Version != "theirs" || !src.CheckedAt.Equal(base) {
					t.Errorf("fedora-44 %+v, want what the file holds", src)
				}
			}
			snap, err := st.LatestSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ch, err := st.RecordFindings(ctx, "image:sha256:aa", snap, []findings.Finding{finding("CVE-1")})
			if err != nil || ch.Stale != tt.wantStale {
				t.Errorf("record = %+v, %v; want stale %v", ch, err, tt.wantStale)
			}
			open, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
			if err != nil || len(open) != 1 {
				t.Fatalf("open findings %+v, %v", open, err)
			}
			first, err := st.Snapshot(ctx, open[0].FirstSeen)
			if err != nil || !first.Time.Equal(base.Add(tt.wantFirst)) {
				t.Errorf("first seen %+v, %v; want %s", first, err, base.Add(tt.wantFirst))
			}
		})
	}
}

// First seen is the earliest time, not the lowest id: data copied from another
// machine can bring an older snapshot after a newer one.
func TestFirstSeenByTime(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image"}); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	newer := snapshot(t, st, base.Add(24*time.Hour), "newer")
	older := snapshot(t, st, base, "older")
	for _, snap := range []*Snapshot{older, newer} {
		if ch, err := st.RecordFindings(ctx, "image:sha256:aa", snap, []findings.Finding{finding("CVE-1")}); err != nil || ch.Stale {
			t.Fatalf("record = %+v, %v", ch, err)
		}
	}
	open, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
	if err != nil || len(open) != 1 || open[0].FirstSeen != older.ID || open[0].LastSeen != newer.ID {
		t.Errorf("open findings %+v, %v; want first seen %d and last seen %d", open, err, older.ID, newer.ID)
	}
}

// A scan reads the data and records findings while an update holds
// vulnerabilities.db for a long write.
func TestScanDuringUpdate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	path := oldStore(t, t.TempDir())
	updating, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := updating.data.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`DELETE FROM fedora_updates`); err != nil {
		t.Fatal(err)
	}
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := st.LatestSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordFindings(ctx, "image:sha256:aa", snap, []findings.Finding{finding("CVE-1")}); err != nil {
		t.Error(err)
	}
	if err := st.MetFedora(ctx, []string{"curl"}, time.Now()); err != nil {
		t.Error(err)
	}
	if err := errors.Join(tx.Rollback(), st.Close(), updating.Close()); err != nil {
		t.Error(err)
	}
}
