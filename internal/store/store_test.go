package store

import (
	"context"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/findings"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "secscan.db"))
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
		{"gone one is back", []string{"CVE-1", "CVE-2", "CVE-3"}, Change{New: 1, Kept: 2}, []string{"CVE-1"}, []string{"CVE-1", "CVE-2", "CVE-3"}},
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
	// CVE-1 went away in the second match and came back in the third, so its
	// history starts again there.
	if got, want := open[0].FirstSeen, snaps[2].ID; got != want {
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

func TestDataKey(t *testing.T) {
	at := time.Now()
	a := &Snapshot{Sources: []SourceState{{Name: "grype-db", Version: "1", CheckedAt: at}, {Name: "govulndb", Version: "2"}}}
	b := &Snapshot{Sources: []SourceState{{Name: "govulndb", Version: "2"}, {Name: "grype-db", Version: "1", CheckedAt: at.Add(time.Hour)}}}
	c := &Snapshot{Sources: []SourceState{{Name: "grype-db", Version: "1"}, {Name: "govulndb", Version: "3"}}}
	tests := []struct {
		name string
		x, y *Snapshot
		same bool
	}{
		{"order and check time do not matter", a, b, true},
		{"a new data version does", a, c, false},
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
