package fedora

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
)

var syncNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// releasedOn is Fedora 44's GA in the tests, and fullFromTest the date from which
// a first sync reads every update as JSON.
var (
	releasedOn   = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	fullFromTest = time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)
)

// seed is what seedFake added.
type seed struct {
	security int // security updates, each naming a CVE in its notes
	named    int // other updates naming a CVE in their notes
	bugAfter int // other updates naming a CVE only in a bug title, pushed since fullFromTest
	bug      int // all updates naming a CVE only in a bug title

	namedBefore      int // of named, those pushed before fullFromTest
	enhancementAfter int // enhancements pushed since fullFromTest
}

// seedFake adds Fedora 44, released ten days ago, and 2500 updates, newest first,
// pushed an hour apart, the newest 12 hours ago: every tenth a security update,
// the next an enhancement whose notes name a CVE, the next a bugfix that names one
// only in a bug title, and the rest enhancements that name none.
func seedFake(f *fakeBodhi) seed {
	f.releases = append(f.releases, map[string]any{"name": "F44", "id_prefix": "FEDORA", "state": "current",
		"released_on": releasedOn.Format(time.DateOnly), "eol": "2027-06-02"})
	var s seed
	for i := 2499; i >= 0; i-- {
		pushedAt := syncNow.Add(-time.Duration(i+12) * time.Hour)
		pushed := pushedAt.Format(bodhiLayout)
		alias := fmt.Sprintf("FEDORA-2026-%05d", i)
		nvr := fmt.Sprintf("pkg%d-1.0-%d.fc44", i%40, i)
		cve := fmt.Sprintf("CVE-2026-%05d", 10000+i)
		switch i % 10 {
		case 0:
			s.security++
			f.add(fakeUpdate(alias, "security", "high", pushed, []string{nvr}, "Fixes "+cve))
		case 1:
			s.named++
			if pushedAt.Before(fullFromTest) {
				s.namedBefore++
			} else {
				s.enhancementAfter++
			}
			f.add(fakeUpdate(alias, "enhancement", "unspecified", pushed, []string{nvr}, "Update to 1.0, which fixes "+cve))
		case 2:
			s.bug++
			if !pushedAt.Before(fullFromTest) {
				s.bugAfter++
			}
			f.add(fakeUpdate(alias, "bugfix", "unspecified", pushed, []string{nvr}, "Update to 1.0", bug{cve + " " + fmt.Sprintf("pkg%d", i%40) + ": overflow", true}))
		default:
			if !pushedAt.Before(fullFromTest) {
				s.enhancementAfter++
			}
			f.add(fakeUpdate(alias, "enhancement", "unspecified", pushed, []string{nvr}, "New upstream release"))
		}
	}
	return s
}

func newTestSource(t *testing.T, fake *fakeBodhi) (*Source, func() int) {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	st := testStore(t)
	pool, _ := testPool(srv, 4)
	src := NewSource(st.DataDB(), pool, 44).(*Source)
	src.now = func() time.Time { return syncNow }
	count := func() int {
		var n int
		if err := st.DataDB().QueryRow(`SELECT COUNT(*) FROM fedora_updates WHERE release = 44`).Scan(&n); err != nil {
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

func batchSizes(batches [][]string) []int {
	var out []int
	for _, b := range batches {
		out = append(out, len(b))
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}

func TestSourceFirstSync(t *testing.T) {
	fake := &fakeBodhi{}
	s := seedFake(fake)
	src, count := newTestSource(t, fake)
	progress := &progressRecorder{}
	res, err := src.Sync(context.Background(), progress)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	from := fullFromTest.Format(pushedLayout)
	if got := sorted(fake.pagesRequested("/updates/", "security", "")); !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Errorf("security pages = %v, want [1 2 3]", got)
	}
	if got, want := len(fake.pagesRequested("/updates/", "bugfix", from)), (s.bugAfter+99)/100; got != want {
		t.Errorf("bugfix pages since %s = %d, want %d", from, got, want)
	}
	if got, want := len(fake.pagesRequested("/updates/", "enhancement", from)), (s.enhancementAfter+99)/100; got != want {
		t.Errorf("enhancement pages since %s = %d, want %d", from, got, want)
	}
	if got := sorted(fake.pagesRequested("/rss/updates/", "", "")); !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Errorf("feed pages = %v, want [1 2 3]", got)
	}
	if got := fake.pagesRequested("/updates/", "", ""); len(got) != 0 {
		t.Errorf("first sync read every update as JSON: pages %v", got)
	}
	// The feed finds the older enhancements naming a CVE; the newer ones are read as JSON already.
	if got := batchSizes(fake.aliasRequests()); !reflect.DeepEqual(got, []int{s.namedBefore}) {
		t.Errorf("alias batches = %v, want one of the %d updates before %s naming a CVE", got, s.namedBefore, from)
	}
	since := syncNow.Add(-overlap).Format(pushedLayout)
	if got := fake.pagesRequested("/updates/", "", since); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("catch-up pages since %s = %v, want [1]", since, got)
	}
	// A bugfix that names its CVE only in a bug title is kept when it was pushed
	// since fullFrom; an older one cannot match an image of the release.
	kept := s.security + s.named + s.bugAfter
	if got := count(); got != kept {
		t.Errorf("stored updates = %d, want %d", got, kept)
	}
	wantFields := []any{"updates", kept, "security", s.security, "cves", kept, "testing", 0}
	if !res.Changed || !reflect.DeepEqual(res.Fields, wantFields) {
		t.Errorf("result = %+v, want changed with fields %v", res, wantFields)
	}
	if progress.last[0] != progress.last[1] || progress.last[1] == 0 {
		t.Errorf("last progress = %v, want complete", progress.last)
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
	left, err := candidates(context.Background(), src.db, 44)
	if err != nil {
		t.Fatal(err)
	}
	if !st.SyncedThrough.Equal(syncNow) || !st.RunStarted.IsZero() || len(done) != 0 || len(left) != 0 {
		t.Errorf("state = %+v, pages %v, candidates %d; want synced through %v and no run", st, done, len(left), syncNow)
	}
}

func TestFullFromRelease(t *testing.T) {
	day := func(s string) *string { return &s }
	cases := []struct {
		name string
		r    releaseInfo
		want string
	}{
		{"60 days before the GA Bodhi gives", releaseInfo{State: "current", ReleasedOn: day("2026-04-28"), EOL: day("2027-06-02")}, "2026-02-27"},
		{"15 months before the end of life of an older release", releaseInfo{State: "archived", EOL: day("2026-12-02")}, "2025-09-02"},
		{"Rawhide reads everything", releaseInfo{State: "pending", EOL: day("2028-05-24")}, ""},
		{"no dates reads everything", releaseInfo{State: "archived"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := fullFromRelease(c.r)
			if (c.want == "" && !got.IsZero()) || (c.want != "" && got.Format(time.DateOnly) != c.want) {
				t.Errorf("fullFromRelease = %v, want %q", got, c.want)
			}
		})
	}
}

func TestSourceResumesCancelledFirstSync(t *testing.T) {
	cases := []struct {
		name     string
		failPath string
		failPage string
		left     fetchedPages // pages a cancelled run left, instead of a failure
		wantDone fetchedPages
		wantSec  []int
		wantFeed []int
	}{
		{name: "the last feed page failed: only it is read again", failPath: "/rss/updates/", failPage: "3",
			wantDone: fetchedPages{"security": {1: true, 2: true, 3: true}, "feed": {1: true, 2: true}}, wantFeed: []int{3}},
		{name: "a security page failed: it and every later page are read", failPath: "/updates/", failPage: "2",
			wantDone: fetchedPages{"security": {1: true}}, wantSec: []int{2, 3}, wantFeed: []int{1, 2, 3}},
		{name: "pages after a gap are read again, as they have shifted",
			left:     fetchedPages{"security": {1: true, 2: true, 3: true}, "feed": {2: true, 3: true}},
			wantDone: fetchedPages{"security": {1: true, 2: true, 3: true}, "feed": {2: true, 3: true}}, wantFeed: []int{1, 2, 3}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := &fakeBodhi{}
			s := seedFake(fake)
			broken := true
			fake.fail = func(r fakeRequest) (int, string) {
				if broken && r.path == c.failPath && r.q.Get("page") == c.failPage && r.q.Get("rows_per_page") != "1" && r.q.Get("pushed_since") == "" {
					return http.StatusInternalServerError, ""
				}
				return 0, ""
			}
			src, count := newTestSource(t, fake)
			// One worker, so the pages are read in order and none starts after a failure.
			srv := src.pool.base
			src.pool, _ = testPool(&httptest.Server{URL: srv}, 1)
			ctx := context.Background()
			if c.left != nil {
				if err := src.tx(ctx, func(tx *sql.Tx) error {
					if err := saveState(ctx, tx, 44, syncState{RunStarted: syncNow}); err != nil {
						return err
					}
					for part, pages := range c.left {
						for page := range pages {
							if _, err := tx.Exec(`INSERT INTO fedora_sync_done(release, part, page) VALUES (44, ?, ?)`, part, page); err != nil {
								return err
							}
						}
					}
					// The security pages read listed every security update.
					for _, u := range fake.updates {
						if u["type"] == "security" {
							if _, err := tx.Exec(`INSERT INTO fedora_sync_seen(release, part, alias) VALUES (44, 'security', ?)`, u["alias"]); err != nil {
								return err
							}
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				res, err := src.Sync(ctx, &progressRecorder{})
				if err == nil {
					t.Fatal("Sync succeeded while a page failed")
				}
				if fix := datasync.FixOf(err); fix != retryFix {
					t.Errorf("fix = %q, want %q", fix, retryFix)
				}
				// The pages written before the failure changed the data.
				version, err := storeVersionOf(src)
				if err != nil {
					t.Fatal(err)
				}
				if res.Version != version || res.DataTime.IsZero() {
					t.Errorf("failed Sync = version %q, data time %v; want the store's version %q and its newest push", res.Version, res.DataTime, version)
				}
			}
			st, done, err := loadState(ctx, src.db, 44)
			if err != nil {
				t.Fatalf("loadState: %v", err)
			}
			got := fetchedPages{}
			for _, part := range []string{"security", "feed"} {
				if done[part] != nil {
					got[part] = done[part]
				}
			}
			if !st.SyncedThrough.IsZero() || st.RunStarted.IsZero() || !reflect.DeepEqual(got, c.wantDone) {
				t.Errorf("state after failure = %+v, pages %v; want a run with pages %v", st, got, c.wantDone)
			}
			fake.mu.Lock()
			broken, fake.requests = false, nil
			fake.mu.Unlock()
			if _, err := src.Sync(ctx, &progressRecorder{}); err != nil {
				t.Fatalf("resumed Sync: %v", err)
			}
			if got := fake.pagesRequested("/updates/", "security", ""); !reflect.DeepEqual(got, c.wantSec) {
				t.Errorf("resumed security pages = %v, want %v", got, c.wantSec)
			}
			if got := fake.pagesRequested("/rss/updates/", "", ""); !reflect.DeepEqual(got, c.wantFeed) {
				t.Errorf("resumed feed pages = %v, want %v", got, c.wantFeed)
			}
			if got, want := count(), s.security+s.named+s.bugAfter; got != want {
				t.Errorf("stored updates = %d, want %d", got, want)
			}
		})
	}
}

func TestSourceReadsPagesAddedDuringRun(t *testing.T) {
	fake := &fakeBodhi{}
	seedFake(fake)
	added := false
	// Bodhi pushes 1000 updates while the first feed page is read, moving the
	// oldest updates to a fourth page.
	fake.fail = func(r fakeRequest) (int, string) {
		if !added && r.path == "/rss/updates/" && r.q.Get("status") == "stable" {
			added = true
			for i := range 1000 {
				pushed := syncNow.Add(-time.Duration(i+1) * time.Minute).Format(bodhiLayout)
				fake.updates = append([]map[string]any{fakeUpdate(fmt.Sprintf("FEDORA-2026-new%04d", i), "enhancement", "unspecified", pushed, []string{"new-1-1.fc44"}, "")}, fake.updates...)
			}
		}
		return 0, ""
	}
	src, _ := newTestSource(t, fake)
	// One worker, so the feed pages are read in order, all after the push.
	src.pool, _ = testPool(&httptest.Server{URL: src.pool.base}, 1)
	if _, err := src.Sync(context.Background(), &progressRecorder{}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got := sorted(fake.pagesRequested("/rss/updates/", "", "")); !reflect.DeepEqual(got, []int{1, 2, 3, 3, 4}) {
		t.Errorf("feed pages = %v, want [1 2 3] and then the last page again and the new fourth", got)
	}
}

func TestSourceRereadsPartThatMissedAnUpdate(t *testing.T) {
	fake := &fakeBodhi{}
	s := seedFake(fake)
	// Rawhide, which has no feed to find the missed update by its CVE again.
	fake.releases[0]["state"], fake.releases[0]["released_on"] = "pending", nil
	// Bodhi pushes a security update after the second security page was read and
	// before the first was, so the last update of the first page moves to the
	// second, which was read already.
	secondRead := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		security := r.URL.Path == "/updates/" && q.Get("type") == "security" && q.Get("rows_per_page") != "1"
		if security && q.Get("page") == "1" {
			select {
			case <-secondRead:
			case <-time.After(10 * time.Second):
				t.Error("the second security page was not read while the first waited")
			}
		}
		fake.ServeHTTP(w, r)
		if security && q.Get("page") == "2" {
			once.Do(func() {
				fake.add(fakeUpdate("FEDORA-2026-pushed", "security", "high", syncNow.Add(-time.Hour).Format(bodhiLayout), []string{"curl-8.18.0-9.fc44"}, "Fixes CVE-2026-99999"))
				close(secondRead)
			})
		}
	}))
	t.Cleanup(srv.Close)
	src, count := newTestSource(t, fake)
	src.pool, _ = testPool(srv, 4)
	if _, err := src.Sync(context.Background(), &progressRecorder{}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got, want := count(), s.security+s.named+s.bug+1; got != want {
		t.Errorf("stored updates = %d, want %d", got, want)
	}
	if got := sorted(fake.pagesRequested("/updates/", "security", "")); !reflect.DeepEqual(got, []int{1, 1, 2, 2, 3, 3}) {
		t.Errorf("security pages = %v, want them read twice", got)
	}
}

func TestSourceFailsWhenPartsKeepMissingUpdates(t *testing.T) {
	fake := &fakeBodhi{}
	seedFake(fake)
	// Bodhi counts one security update more than its pages list.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path == "/updates/" && q.Get("type") == "security" && q.Get("rows_per_page") == "1" {
			writeJSON(w, map[string]any{"updates": []any{}, "page": 1, "pages": 251, "total": 251})
			return
		}
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	src, _ := newTestSource(t, fake)
	src.pool, _ = testPool(srv, 4)
	_, err := src.Sync(context.Background(), &progressRecorder{})
	if err == nil || !strings.Contains(err.Error(), "security (250 of 251)") {
		t.Fatalf("Sync error = %v, want the security part named as incomplete", err)
	}
	st, _, err := loadState(context.Background(), src.db, 44)
	if err != nil {
		t.Fatal(err)
	}
	if !st.SyncedThrough.IsZero() {
		t.Errorf("synced through %v after an incomplete sync", st.SyncedThrough)
	}
	if got, want := len(fake.pagesRequested("/updates/", "security", "")), 3*(maxRereads+1); got != want {
		t.Errorf("security pages read %d times, want %d", got, want)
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
	fake.add(fakeUpdate("FEDORA-2026-bug", "bugfix", "unspecified", tomorrow.Add(-9*time.Hour).Format(bodhiLayout), []string{"rclone-1.75.2-1.fc44"}, "Update to 1.75.2", bug{"CVE-2026-56855 rclone: denial of service", true}))
	fake.mu.Lock()
	fake.requests = nil
	fake.mu.Unlock()

	cases := []struct {
		name        string
		wantText    string
		wantChanged bool
		wantFields  []any
	}{
		{"new updates since the last sync, also one naming its CVE only in a bug", "+2 updates · 1 security · 2 CVEs", true, []any{"updates", 2, "security", 1, "cves", 2, "testing", 0}},
		{"nothing new", "no new updates", false, []any{"updates", 0, "security", 0, "cves", 0, "testing", 0}},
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
	if got := fake.pagesRequested("/updates/", "", since); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("daily sync pages since %s = %v, want [1]", since, got)
	}
	if got := fake.pagesRequested("/rss/updates/", "", ""); len(got) != 0 {
		t.Errorf("daily sync read the feed: pages %v", got)
	}
}

func storeVersionOf(src *Source) (string, error) {
	v, _, err := storeVersion(context.Background(), src.db, src.release)
	if err != nil {
		return "", fmt.Errorf("store version: %w", err)
	}
	return v, nil
}
