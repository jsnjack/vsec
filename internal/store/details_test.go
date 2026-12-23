package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

func TestDetailsRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image", Digest: "sha256:aa", Created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	snap := snapshot(t, st, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), "1")
	added := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	full := findings.Details{
		Description: "A flaw.", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSSScore: 9.8, CVSSSource: "nvd@nist.gov",
		CWEs: []string{"CWE-787"}, EPSSPercentile: 0.95, KEVAdded: added, KEVDue: added.AddDate(0, 0, 21), Ransomware: true, Status: findings.StatusDisputed,
		Page: "https://access.redhat.com/security/cve/CVE-2026-1",
	}
	a := finding("CVE-2026-1")
	a.Details = full
	a.FixDate = time.Date(2026, 11, 28, 1, 0, 0, 0, time.UTC)
	a.SeverityFrom = "Debian"
	a.NoDistroFix, a.FixedUpstream = "Fedora bug 1 is open", "4.17.21"
	a.FixInTesting, a.FixExpected, a.FixOutlook = "lodash-4.17.21-1.fc44", time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC), "Fix in testing: …"
	// The same id in another package, from a matcher that knew less: the
	// stored details keep what the first finding had.
	b := finding("CVE-2026-1")
	b.Package = "lodash-es"
	b.Details = findings.Details{Description: "Shorter."}
	c := finding("GO-2026-2")
	if _, err := st.RecordFindings(ctx, "image:sha256:aa", snap, []findings.Finding{a, b, c}); err != nil {
		t.Fatal(err)
	}
	hist, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]findings.Finding{}
	for _, h := range hist {
		got[h.Package+" "+h.ID] = h.Finding
	}
	if f := got["lodash CVE-2026-1"]; !reflect.DeepEqual(f.Details, full) || !f.FixDate.Equal(a.FixDate) || f.SeverityFrom != "Debian" {
		t.Errorf("lodash: details\n%+v\nfix date %v, severity from %q; want\n%+v\n%v, Debian", f.Details, f.FixDate, f.SeverityFrom, full, a.FixDate)
	}
	if f := got["lodash CVE-2026-1"]; f.NoDistroFix != a.NoDistroFix || f.FixedUpstream != a.FixedUpstream {
		t.Errorf("lodash: no distribution fix %q, fixed upstream %q; want %q, %q", f.NoDistroFix, f.FixedUpstream, a.NoDistroFix, a.FixedUpstream)
	}
	if f := got["lodash CVE-2026-1"]; f.FixInTesting != a.FixInTesting || !f.FixExpected.Equal(a.FixExpected) || f.FixOutlook != a.FixOutlook {
		t.Errorf("lodash: in testing %q, expected %v, outlook %q; want %q, %v, %q", f.FixInTesting, f.FixExpected, f.FixOutlook, a.FixInTesting, a.FixExpected, a.FixOutlook)
	}
	if f := got["lodash-es CVE-2026-1"]; f.Details.Description != "A flaw." || !f.FixDate.IsZero() {
		t.Errorf("lodash-es: description %q, fix date %v; want the shared details and no fix date", f.Details.Description, f.FixDate)
	}
	if f := got["lodash GO-2026-2"]; f.Details.CVSS != "" || f.Details.Status != "" {
		t.Errorf("GO-2026-2: details %+v, want none", f.Details)
	}
}

// TestOpenAddsColumns opens a store created before fix_date, severity_from
// and reopened_at existed.
func TestOpenAddsColumns(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vsec.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE findings (inventory_id TEXT NOT NULL, key TEXT NOT NULL, location TEXT NOT NULL, ecosystem TEXT NOT NULL,
		package TEXT NOT NULL, version TEXT NOT NULL, source_package TEXT NOT NULL, vuln_id TEXT NOT NULL, aliases TEXT NOT NULL, severity INTEGER NOT NULL,
		fixed_in TEXT NOT NULL, fix_state TEXT NOT NULL, advisory TEXT NOT NULL, matchers TEXT NOT NULL, data TEXT NOT NULL, reachability TEXT NOT NULL,
		shipped INTEGER NOT NULL, kev INTEGER NOT NULL, epss REAL NOT NULL, paths TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
		gone_at INTEGER, PRIMARY KEY (inventory_id, key))`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second open finds the column there
		st, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		for _, column := range []string{"fix_date", "severity_from", "reopened_at"} {
			var n int
			if err := st.local.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('findings') WHERE name = ?`, column).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("%s columns: %d, want 1", column, n)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A store created before releases kept their priority settings opens, reads
// its releases without them, and saves new ones with them.
func TestOpenOldReleases(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vsec.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE releases (product TEXT NOT NULL, release TEXT NOT NULL, commit_id TEXT NOT NULL, scanned_at TEXT NOT NULL, PRIMARY KEY (product, release))`,
		`INSERT INTO releases VALUES ('app', 'v1.0', 'abc', '2026-12-01T00:00:00Z')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	old, err := st.Release(ctx, "app", "v1.0")
	if err != nil || old == nil || old.Commit != "abc" || old.Policy != nil {
		t.Fatalf("old release = %+v, %v; want commit abc without settings", old, err)
	}
	policy := &findings.Policy{EPSS: 0.5}
	if err := st.SaveRelease(ctx, Release{Product: "app", Release: "v2.0", Commit: "def", Policy: policy}); err != nil {
		t.Fatal(err)
	}
	if r, err := st.Release(ctx, "app", "v2.0"); err != nil || !reflect.DeepEqual(r.Policy, policy) {
		t.Errorf("new release = %+v, %v; want its settings", r, err)
	}
}
