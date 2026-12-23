package store

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	return st
}

func snapshot(t *testing.T, st *Store, at time.Time, version string) *Snapshot {
	t.Helper()
	snap := &Snapshot{Time: at, Version: "test", Sources: []SourceState{{Name: "grype-db", CheckedAt: at, DataTime: at, Version: version}}}
	if err := st.RecordSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	return snap
}

func finding(id string) findings.Finding {
	return findings.Finding{Inventory: "image:sha256:aa", Location: "web", Ecosystem: "npm", Package: "lodash", Version: "4.17.20", ID: id, Severity: findings.High, Shipped: true}
}

func TestRecordFindings(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image", Digest: "sha256:aa", Created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	steps := []struct {
		name      string
		ids       []string
		want      Change
		wantAdded []string
		wantOpen  []string
	}{
		{"first match", []string{"CVE-1", "CVE-2"}, Change{New: 2}, []string{"CVE-1", "CVE-2"}, []string{"CVE-1", "CVE-2"}},
		{"one gone, one new", []string{"CVE-2", "CVE-3"}, Change{New: 1, Gone: 1, Kept: 1}, []string{"CVE-3"}, []string{"CVE-2", "CVE-3"}},
		{"gone one is back", []string{"CVE-1", "CVE-2", "CVE-3"}, Change{Reopened: 1, Kept: 2}, nil, []string{"CVE-1", "CVE-2", "CVE-3"}},
		{"duplicates count once", []string{"CVE-1", "CVE-1"}, Change{Gone: 2, Kept: 1}, nil, []string{"CVE-1"}},
	}
	var snaps []*Snapshot
	for i, step := range steps {
		snap := snapshot(t, st, base.Add(time.Duration(i)*24*time.Hour), step.name)
		snaps = append(snaps, snap)
		var list []findings.Finding
		for _, id := range step.ids {
			list = append(list, finding(id))
		}
		ch, err := st.RecordFindings(ctx, "image:sha256:aa", snap, list)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		var added []string
		for _, f := range ch.Added {
			added = append(added, f.ID)
		}
		ch.Added = nil
		if !reflect.DeepEqual(ch, step.want) || !reflect.DeepEqual(added, step.wantAdded) {
			t.Fatalf("%s: change %+v added %v, want %+v added %v", step.name, ch, added, step.want, step.wantAdded)
		}
		open, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, h := range open {
			ids = append(ids, h.ID)
		}
		sort.Strings(ids)
		if !reflect.DeepEqual(ids, step.wantOpen) {
			t.Fatalf("%s: open %v, want %v", step.name, ids, step.wantOpen)
		}
	}
	open, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
	if err != nil {
		t.Fatal(err)
	}
	// CVE-1 went away in the second match and came back in the third: the
	// same vulnerability, so it keeps the first seen of the first match.
	if got, want := open[0].FirstSeen, snaps[0].ID; got != want {
		t.Errorf("CVE-1 first seen in snapshot %d, want %d", got, want)
	}
	if got, want := open[0].LastSeen, snaps[3].ID; got != want {
		t.Errorf("CVE-1 last seen in snapshot %d, want %d", got, want)
	}
	matched, err := st.MatchedWith(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := matched["image:sha256:aa"], DataKey(snaps[3]); got != want {
		t.Errorf("matched with %q, want %q", got, want)
	}
	oldest, never, err := st.OldestMatch(ctx, []string{"image:sha256:aa", "image:sha256:bb"})
	if err != nil {
		t.Fatal(err)
	}
	if !oldest.Equal(snaps[3].Time) || never != 1 {
		t.Errorf("oldest match %s, %d never matched; want %s, 1", oldest, never, snaps[3].Time)
	}
}

// A finding keeps the first seen of every stored finding of the same package
// version that shares an id with it, as when a GHSA gains a CVE id, which
// becomes its primary id, or when it comes back after it was marked gone.
func TestRecordFindingsKeepsFirstSeen(t *testing.T) {
	type match struct {
		id, version string
		aliases     []string
	}
	ghsa := match{id: "GHSA-1", version: "4.17.20"}
	withCVE := match{id: "CVE-1", version: "4.17.20", aliases: []string{"GHSA-1"}}
	tests := []struct {
		name         string
		steps        [][]match
		want         Change // of the last step
		wantFirst    map[string]int
		wantReopened map[string]int // id → step it came back in
		wantRows     int
	}{
		{"a CVE id added to a GHSA", [][]match{{ghsa}, {withCVE}},
			Change{Kept: 1}, map[string]int{"CVE-1": 0}, nil, 1},
		{"the GHSA primary again", [][]match{{withCVE}, {ghsa}},
			Change{Kept: 1}, map[string]int{"GHSA-1": 0}, nil, 1},
		{"a GHSA split into two CVEs", [][]match{{{id: "GHSA-1", version: "4.17.20", aliases: []string{"CVE-1", "CVE-2"}}},
			{withCVE, {id: "CVE-2", version: "4.17.20", aliases: []string{"GHSA-1"}}}},
			Change{Kept: 2}, map[string]int{"CVE-1": 0, "CVE-2": 0}, nil, 2},
		{"back after it was gone", [][]match{{withCVE}, {}, {withCVE}},
			Change{Reopened: 1}, map[string]int{"CVE-1": 0}, map[string]int{"CVE-1": 2}, 1},
		{"back under a new id after it was gone", [][]match{{ghsa}, {}, {withCVE}},
			Change{Reopened: 1}, map[string]int{"CVE-1": 0}, map[string]int{"CVE-1": 2}, 1},
		{"another version is another finding", [][]match{{ghsa}, {{id: "CVE-1", version: "4.17.21", aliases: []string{"GHSA-1"}}}},
			Change{New: 1, Gone: 1}, map[string]int{"CVE-1": 1}, nil, 2},
		{"unrelated ids stay apart", [][]match{{{id: "CVE-1", version: "4.17.20"}}, {{id: "CVE-2", version: "4.17.20"}}},
			Change{New: 1, Gone: 1}, map[string]int{"CVE-2": 1}, nil, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := openTest(t)
			if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image", Digest: "sha256:aa"}); err != nil {
				t.Fatal(err)
			}
			base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			stepOf := map[int64]int{}
			var ch Change
			for i, step := range tt.steps {
				snap := snapshot(t, st, base.Add(time.Duration(i)*24*time.Hour), fmt.Sprint(i))
				stepOf[snap.ID] = i
				var list []findings.Finding
				for _, m := range step {
					f := finding(m.id)
					f.Version, f.Aliases = m.version, m.aliases
					list = append(list, f)
				}
				var err error
				if ch, err = st.RecordFindings(ctx, "image:sha256:aa", snap, list); err != nil {
					t.Fatal(err)
				}
			}
			ch.Added = nil
			if !reflect.DeepEqual(ch, tt.want) {
				t.Errorf("change %+v, want %+v", ch, tt.want)
			}
			open, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
			if err != nil {
				t.Fatal(err)
			}
			first := map[string]int{}
			for _, h := range open {
				first[h.ID] = stepOf[h.FirstSeen]
			}
			if !reflect.DeepEqual(first, tt.wantFirst) {
				t.Errorf("first seen in step %v, want %v", first, tt.wantFirst)
			}
			reopened := map[string]int{}
			rows, err := st.local.QueryContext(ctx, `SELECT vuln_id, reopened_at FROM findings WHERE reopened_at IS NOT NULL`)
			if err != nil {
				t.Fatal(err)
			}
			defer closeRows(rows)
			for rows.Next() {
				var id string
				var at int64
				if err := rows.Scan(&id, &at); err != nil {
					t.Fatal(err)
				}
				reopened[id] = stepOf[at]
			}
			if len(reopened) > 0 || len(tt.wantReopened) > 0 {
				if !reflect.DeepEqual(reopened, tt.wantReopened) {
					t.Errorf("reopened in step %v, want %v", reopened, tt.wantReopened)
				}
			}
			var n int
			if err := st.local.QueryRowContext(ctx, `SELECT count(*) FROM findings`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != tt.wantRows {
				t.Errorf("%d rows in the history, want %d", n, tt.wantRows)
			}
		})
	}
}

func TestDataKey(t *testing.T) {
	at := time.Now()
	a := &Snapshot{Sources: []SourceState{{Name: "grype-db", Version: "1", CheckedAt: at}, {Name: "govulndb", Version: "2"}}}
	b := &Snapshot{Sources: []SourceState{{Name: "govulndb", Version: "2"}, {Name: "grype-db", Version: "1", CheckedAt: at.Add(time.Hour)}}}
	c := &Snapshot{Sources: []SourceState{{Name: "grype-db", Version: "1"}, {Name: "govulndb", Version: "3"}}}
	upgraded := &Snapshot{Sources: a.Sources, MatchedBy: "v0.2.0"}
	tests := []struct {
		name string
		x, y *Snapshot
		same bool
	}{
		{"order and check time do not matter", a, b, true},
		{"a new data version does", a, c, false},
		{"another vsec version does", a, upgraded, false},
		{"no snapshot", nil, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DataKey(tt.x) == DataKey(tt.y); got != tt.same {
				t.Errorf("same key = %v, want %v", got, tt.same)
			}
		})
	}
}

func TestWantedFedora(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.WantFedora(ctx, 43); err != nil {
		t.Fatal(err)
	}
	if err := st.WantFedora(ctx, 43); err != nil {
		t.Fatal(err)
	}
	for _, inv := range []Inventory{
		{ID: "image:sha256:aa", Kind: "image", Distro: "fedora:44"},
		{ID: "image:sha256:bb", Kind: "image", Distro: "debian:12"},
		{ID: "image:sha256:cc", Kind: "image", Distro: "fedora:43"},
	} {
		if err := st.SaveInventory(ctx, inv); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.WantedFedora(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{43, 44}; !reflect.DeepEqual(got, want) {
		t.Errorf("wanted %v, want %v", got, want)
	}
}

func TestRelease(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	for _, inv := range []Inventory{{ID: "source:app@abc", Kind: "source", Product: "app", Commit: "abc"}, {ID: "image:sha256:aa", Kind: "image", Digest: "sha256:aa"}} {
		if err := st.SaveInventory(ctx, inv); err != nil {
			t.Fatal(err)
		}
	}
	scanned := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	r := Release{Product: "app", Release: "v1.0", Commit: "abc", Scanned: scanned, Inventories: map[string]string{"source": "source:app@abc", "web": "image:sha256:aa"}}
	if err := st.SaveRelease(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.Scanned = scanned.Add(time.Hour)
	if err := st.SaveRelease(ctx, r); err != nil {
		t.Fatal(err)
	}
	got, err := st.Release(ctx, "app", "v1.0")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, &r) {
		t.Errorf("release %+v, want %+v", got, r)
	}
	missing, err := st.Release(ctx, "app", "v2.0")
	if err != nil || missing != nil {
		t.Errorf("missing release = %v, %v; want nil, nil", missing, err)
	}
	all, err := st.Releases(ctx)
	if err != nil || len(all) != 1 {
		t.Errorf("releases = %v, %v; want one", all, err)
	}
}

// A release's report names each inventory as the release does, whatever name
// the scan that last matched it recorded: two releases may share an image
// under different names, and a rescan matches it under the manifest's name.
func TestReleaseFindings(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image", Digest: "sha256:aa"}); err != nil {
		t.Fatal(err)
	}
	snap := snapshot(t, st, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "1")
	f := finding("CVE-1")
	f.Location = "frontend"
	if _, err := st.RecordFindings(ctx, "image:sha256:aa", snap, []findings.Finding{f}); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		inventories map[string]string
		want        string
	}{
		{"the release's own name", map[string]string{"shop-frontend": "image:sha256:aa"}, "shop-frontend"},
		{"the name the history has", map[string]string{"frontend": "image:sha256:aa"}, "frontend"},
		{"the first of two names", map[string]string{"web (2)": "image:sha256:aa", "web": "image:sha256:aa"}, "web"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hist, err := st.ReleaseFindings(ctx, &Release{Product: "app", Release: "v1", Inventories: tt.inventories})
			if err != nil {
				t.Fatal(err)
			}
			if len(hist) != 1 || hist[0].Location != tt.want || hist[0].ID != "CVE-1" {
				t.Errorf("findings %+v, want CVE-1 under %q", hist, tt.want)
			}
		})
	}
}

// Location is the name of the scan that last recorded the inventory's
// findings, which a rescan keeps.
func TestLocation(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image", Digest: "sha256:aa"}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Location(ctx, "image:sha256:aa"); err != nil || got != "" {
		t.Errorf("location before any finding = %q, %v; want none", got, err)
	}
	snap := snapshot(t, st, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "1")
	record := func(location string, ids ...string) {
		t.Helper()
		var list []findings.Finding
		for _, id := range ids {
			f := finding(id)
			f.Location = location
			list = append(list, f)
		}
		if _, err := st.RecordFindings(ctx, "image:sha256:aa", snap, list); err != nil {
			t.Fatal(err)
		}
	}
	// The second scan uses the same data, so the finding it no longer has
	// keeps the same last seen and the first scan's name.
	record("frontend", "CVE-1", "CVE-2")
	record("shop-frontend", "CVE-1")
	if got, err := st.Location(ctx, "image:sha256:aa"); err != nil || got != "shop-frontend" {
		t.Errorf("location = %q, %v; want shop-frontend", got, err)
	}
}

// A release keeps the priority settings its scan used, so its report rates
// findings as the scan did.
func TestReleasePolicy(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	policy := &findings.Policy{EPSS: 0.5, Deadlines: map[findings.Severity]int{findings.Critical: 15, findings.Unknown: 365}, Exposure: map[string]string{"gateway": findings.ExposureInternet}}
	tests := []struct {
		name   string
		policy *findings.Policy
		want   *findings.Policy
	}{
		{"saved with the release", policy, policy},
		{"saved again without settings keeps them", nil, policy},
		{"EPSS 0 counts only known exploited ones", &findings.Policy{}, &findings.Policy{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := st.SaveRelease(ctx, Release{Product: "app", Release: "v1.0", Policy: tt.policy}); err != nil {
				t.Fatal(err)
			}
			got, err := st.Release(ctx, "app", "v1.0")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Policy, tt.want) {
				t.Errorf("policy %+v, want %+v", got.Policy, tt.want)
			}
		})
	}
}

// A matching run with older data than the inventory's history already holds,
// as when a long rescan overlaps an update and a scan, records nothing.
func TestRecordFindingsRefusesOlderData(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.SaveInventory(ctx, Inventory{ID: "image:sha256:aa", Kind: "image", Digest: "sha256:aa"}); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	older := snapshot(t, st, base, "1")
	newer := snapshot(t, st, base.Add(24*time.Hour), "2")
	if _, err := st.RecordFindings(ctx, "image:sha256:aa", newer, []findings.Finding{finding("CVE-1")}); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		snap      *Snapshot
		wantStale bool
		wantOpen  []string
	}{
		{"older data", older, true, []string{"CVE-1"}},
		{"the same data again", newer, false, []string{"CVE-2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ch, err := st.RecordFindings(ctx, "image:sha256:aa", tt.snap, []findings.Finding{finding("CVE-2")})
			if err != nil {
				t.Fatal(err)
			}
			if ch.Stale != tt.wantStale {
				t.Errorf("stale = %v, want %v", ch.Stale, tt.wantStale)
			}
			open, err := st.OpenFindings(ctx, []string{"image:sha256:aa"})
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, h := range open {
				ids = append(ids, h.ID)
			}
			if !reflect.DeepEqual(ids, tt.wantOpen) {
				t.Errorf("open %v, want %v", ids, tt.wantOpen)
			}
			matched, err := st.MatchedWith(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := matched["image:sha256:aa"]; got != DataKey(newer) {
				t.Errorf("matched with %q, want the newer data's key %q", got, DataKey(newer))
			}
		})
	}
}

// Several vsecs may start at once where no store exists yet, as the first
// checks on a new CI server do.
func TestOpenCreatesOnce(t *testing.T) {
	for range 20 {
		path := filepath.Join(t.TempDir(), "vsec", "vsec.db")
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
	}
}
