package fedora

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeBugzilla serves the open trackers of components as Bugzilla's REST
// search does for an anonymous client: 20 a page at most, by offset.
type fakeBugzilla struct {
	mu       sync.Mutex
	bugs     []bugzillaBug
	requests int
	fail     int // answer this many requests with 503 first
}

func (f *fakeBugzilla) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if f.fail > 0 {
		f.fail--
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	if q.Get("product") != "Fedora" || q.Get("keywords") != "SecurityTracking" || q.Get("limit") == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": true, "message": "unexpected query " + r.URL.RawQuery})
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit = min(limit, 20)
	var match []bugzillaBug
	for _, b := range f.bugs {
		if slices.Contains(q["component"], b.Component[0]) {
			match = append(match, b)
		}
	}
	page := match[min(offset, len(match)):min(offset+limit, len(match))]
	_ = json.NewEncoder(w).Encode(bugzillaPage{Bugs: page, Total: len(match)})
}

// Sync reads every open tracker of the components scans met, past
// Bugzilla's 20 a page, retries a busy server, and replaces what it stored.
func TestTrackerSourceSync(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	db := st.DataDB()
	fake := &fakeBugzilla{fail: 1}
	for i := range 45 {
		fake.bugs = append(fake.bugs, bugzillaBug{ID: 1000 + i, Component: []string{"openssl"},
			Summary: fmt.Sprintf("CVE-2026-%d openssl: flaw %d [fedora-all]", 20000+i, i)})
	}
	fake.bugs = append(fake.bugs,
		bugzillaBug{ID: 2000, Component: []string{"libxml2"}, Summary: "CVE-2026-30001 CVE-2026-30002 libxml2: two flaws [fedora-44]"},
		bugzillaBug{ID: 2001, Component: []string{"libxml2"}, Summary: "libxml2: not a CVE tracker [fedora-all]"},
		bugzillaBug{ID: 2002, Component: []string{"zlib"}, Summary: "CVE-2026-30003 zlib: a component no scan met [fedora-all]"},
	)
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for name, seen := range map[string]string{"openssl": "2026-12-14", "libxml2": "2026-12-01", "glibc": "2026-01-01"} {
		if _, err := db.Exec(`INSERT INTO fedora_components(name, seen) VALUES (?, ?)`, name, seen); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO fedora_trackers(bug, component, cve, scope) VALUES (1, 'openssl', 'CVE-2025-99999', 'all')`); err != nil {
		t.Fatal(err)
	}
	src := &TrackerSource{st: st, db: db, base: srv.URL, client: srv.Client(), now: func() time.Time { return now },
		sleep: func(context.Context, time.Duration) error { return nil }}

	res, err := src.Sync(ctx, &progressRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != "46 open · 2 components" || !res.Changed {
		t.Errorf("result %q changed %v", res.Text, res.Changed)
	}
	// 45 openssl trackers take three pages; the busy answer one more request.
	if fake.requests != 4 {
		t.Errorf("%d requests, want 4", fake.requests)
	}
	rows := storedRows(t, db, `SELECT component || ' ' || cve || ' ' || scope FROM fedora_trackers WHERE component <> 'openssl' OR bug IN (1, 1000, 1044) ORDER BY bug, cve`)
	want := []string{"openssl CVE-2026-20000 all", "openssl CVE-2026-20044 all", "libxml2 CVE-2026-30001 44", "libxml2 CVE-2026-30002 44"}
	if !slices.Equal(rows, want) {
		t.Errorf("trackers %q, want %q", rows, want)
	}
	if n := storedRows(t, db, `SELECT COUNT(*) FROM fedora_trackers`); n[0] != "47" {
		t.Errorf("%s trackers stored, want 47", n[0])
	}
	// glibc, not met for 180 days, is forgotten.
	if got := storedRows(t, db, `SELECT name FROM fedora_components ORDER BY name`); !slices.Equal(got, []string{"libxml2", "openssl"}) {
		t.Errorf("components %q", got)
	}

	again, err := src.Sync(ctx, &progressRecorder{})
	if err != nil || again.Changed || again.Version != res.Version {
		t.Errorf("second sync changed %v, version %q, %v", again.Changed, again.Version, err)
	}
}

func TestParseTracker(t *testing.T) {
	cases := []struct {
		summary string
		want    []string
	}{
		{"CVE-2026-1234 openssl: flaw [fedora-all]", []string{"CVE-2026-1234 all"}},
		{"CVE-2026-1234, CVE-2026-5678 curl: two [fedora-43]", []string{"CVE-2026-1234 43", "CVE-2026-5678 43"}},
		{"CVE-2026-1234 openssl: no scope", nil},
		{"openssl: no CVE [fedora-all]", nil},
		{"TRIAGE CVE-2026-1234 openssl: not leading [fedora-all]", nil},
	}
	for _, c := range cases {
		var got []string
		for _, tr := range parseTracker(bugzillaBug{ID: 1, Component: []string{"openssl"}, Summary: c.summary}) {
			got = append(got, tr.CVE+" "+tr.Scope)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("parseTracker(%q) = %q, want %q", c.summary, got, c.want)
		}
	}
}

// The components of a vulnerabilities.db copied from another machine keep
// their trackers, those scans on this machine met are added, and until they
// are, the trackers count as not read.
func TestTrackerComponentsMerge(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Now()
	day := func(ago int) string { return now.AddDate(0, 0, -ago).UTC().Format(time.DateOnly) }
	if _, err := st.DataDB().Exec(`INSERT INTO fedora_components(name, seen) VALUES ('openssl', ?), ('curl', ?), ('glibc', ?)`, day(1), day(170), day(200)); err != nil {
		t.Fatal(err)
	}
	read := func(want bool) {
		t.Helper()
		if got, err := TrackersRead(ctx, st); err != nil || got != want {
			t.Errorf("trackers read = %v, %v; want %v", got, err, want)
		}
	}
	read(true)
	if err := st.MetFedora(ctx, []string{"curl", "zlib"}, now); err != nil {
		t.Fatal(err)
	}
	read(false)
	src := &TrackerSource{st: st, db: st.DataDB(), now: func() time.Time { return now }}
	got, err := src.components(ctx)
	if want := []string{"curl", "openssl", "zlib"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("components %q, %v; want %q", got, err, want)
	}
	if got := storedRows(t, st.DataDB(), `SELECT seen FROM fedora_components WHERE name = 'curl'`); got[0] != day(0) {
		t.Errorf("curl last met %q, want the newer day %q", got, day(0))
	}
	read(true)
}
