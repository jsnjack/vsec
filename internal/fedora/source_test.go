package fedora

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/datasync"
)

var syncNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// seedFake adds 250 updates over three pages; every third is a security update
// naming a CVE, the rest are enhancements that are not kept.
func seedFake(f *fakeBodhi) (kept int) {
	for i := 249; i >= 0; i-- {
		pushed := syncNow.Add(-time.Duration(i+12) * time.Hour).Format(bodhiLayout)
		alias := fmt.Sprintf("FEDORA-2026-%04d", i)
		nvr := fmt.Sprintf("pkg%d-1.0-%d.fc44", i%40, i)
		if i%3 == 0 {
			kept++
			f.add(fakeUpdate(alias, "security", "high", pushed, []string{nvr}, fmt.Sprintf("Fixes CVE-2026-%05d", 10000+i)))
			continue
		}
		f.add(fakeUpdate(alias, "enhancement", "unspecified", pushed, []string{nvr}, "New upstream release"))
	}
	return kept
}

func newTestSource(t *testing.T, fake *fakeBodhi) (*Source, func() int) {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	st := testStore(t)
	pool, _ := testPool(srv, 4)
	src := NewSource(st.DB(), pool, 44).(*Source)
	src.now = func() time.Time { return syncNow }
	count := func() int {
		var n int
		if err := st.DB().QueryRow(`SELECT COUNT(*) FROM fedora_updates WHERE release = 44`).Scan(&n); err != nil {
			t.Fatalf("count updates: %v", err)
		}
		return n
	}
	return src, count
}

func sorted(pages []int) []int {
	sort.Ints(pages)
	return pages
}

func TestSourceFirstSync(t *testing.T) {
	fake := &fakeBodhi{}
	kept := seedFake(fake)
	src, count := newTestSource(t, fake)
	progress := &progressRecorder{}
	res, err := src.Sync(context.Background(), progress)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got := sorted(fake.pagesRequested("")); !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Errorf("full sync pages = %v, want [1 2 3]", got)
	}
	since := syncNow.Add(-overlap).Format(pushedLayout)
	if got := fake.pagesRequested(since); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("catch-up pages since %s = %v, want [1]", since, got)
	}
	if got := count(); got != kept {
		t.Errorf("stored updates = %d, want %d kept", got, kept)
	}
	wantFields := []any{"updates", kept, "security", kept, "cves", kept}
	if !res.Changed || !reflect.DeepEqual(res.Fields, wantFields) {
		t.Errorf("result = %+v, want changed with fields %v", res, wantFields)
	}
	if want := syncNow.Add(-12 * time.Hour); !res.DataTime.Equal(want) {
		t.Errorf("DataTime = %v, want newest push %v", res.DataTime, want)
	}
	if res.Version == "" || src.ID() != "fedora-44" || src.Label() != "Fedora 44" {
		t.Errorf("version %q, id %q, label %q", res.Version, src.ID(), src.Label())
	}
	st, done, err := loadState(context.Background(), src.db, 44)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if !st.SyncedThrough.Equal(syncNow) || !st.RunStarted.IsZero() || len(done) != 0 {
		t.Errorf("state = %+v, pages %v; want synced through %v and no run", st, done, syncNow)
	}
}

func TestSourceResumesCancelledFirstSync(t *testing.T) {
	fake := &fakeBodhi{}
	kept := seedFake(fake)
	broken := true
	fake.fail = func(q url.Values) (int, string) {
		if broken && q.Get("page") == "3" && q.Get("pushed_since") == "" {
			return http.StatusInternalServerError, ""
		}
		return 0, ""
	}
	src, count := newTestSource(t, fake)
	_, err := src.Sync(context.Background(), &progressRecorder{})
	if err == nil {
		t.Fatal("Sync succeeded while page 3 failed")
	}
	if fix := datasync.FixOf(err); fix != retryFix {
		t.Errorf("fix = %q, want %q", fix, retryFix)
	}
	st, done, err := loadState(context.Background(), src.db, 44)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if !st.SyncedThrough.IsZero() || st.RunStarted.IsZero() || st.RunPages != 3 || !reflect.DeepEqual(done, map[int]bool{1: true, 2: true}) {
		t.Errorf("state after failure = %+v, pages %v; want run of 3 pages with 1 and 2 kept", st, done)
	}
	fake.mu.Lock()
	broken, fake.requests = false, nil
	fake.mu.Unlock()
	if _, err := src.Sync(context.Background(), &progressRecorder{}); err != nil {
		t.Fatalf("resumed Sync: %v", err)
	}
	if got := fake.pagesRequested(""); !reflect.DeepEqual(got, []int{3}) {
		t.Errorf("resumed sync pages = %v, want only [3]", got)
	}
	if got := count(); got != kept {
		t.Errorf("stored updates = %d, want %d", got, kept)
	}
}

func TestSourceDailySync(t *testing.T) {
	fake := &fakeBodhi{}
	seedFake(fake)
	src, _ := newTestSource(t, fake)
	if _, err := src.Sync(context.Background(), &progressRecorder{}); err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	first, err := storeVersionOf(src)
	if err != nil {
		t.Fatal(err)
	}
	tomorrow := syncNow.Add(24 * time.Hour)
	src.now = func() time.Time { return tomorrow }
	fake.add(fakeUpdate("FEDORA-2026-new", "security", "urgent", tomorrow.Add(-10*time.Hour).Format(bodhiLayout), []string{"curl-8.18.0-9.fc44"}, "", bug{"CVE-2026-11352 curl: overflow", true}))
	fake.mu.Lock()
	fake.requests = nil
	fake.mu.Unlock()

	cases := []struct {
		name        string
		wantText    string
		wantChanged bool
		wantFields  []any
	}{
		{"new update since the last sync", "+1 updates · 1 security · 1 CVEs", true, []any{"updates", 1, "security", 1, "cves", 1}},
		{"nothing new", "no new updates", false, []any{"updates", 0, "security", 0, "cves", 0}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := src.Sync(context.Background(), &progressRecorder{})
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if res.Text != c.wantText || res.Changed != c.wantChanged || !reflect.DeepEqual(res.Fields, c.wantFields) {
				t.Errorf("result = %+v, want %q changed=%v fields %v", res, c.wantText, c.wantChanged, c.wantFields)
			}
			if c.wantChanged && res.Version == first {
				t.Errorf("version did not change: %s", res.Version)
			}
		})
	}
	since := syncNow.Add(-overlap).Format(pushedLayout)
	if got := fake.pagesRequested(since); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("daily sync pages since %s = %v, want [1]", since, got)
	}
}

func storeVersionOf(src *Source) (string, error) {
	v, _, err := storeVersion(context.Background(), src.db, src.release)
	if err != nil {
		return "", fmt.Errorf("store version: %w", err)
	}
	return v, nil
}
