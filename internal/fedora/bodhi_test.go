package fedora

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFetchPageRetries(t *testing.T) {
	cases := []struct {
		name        string
		failures    int
		status      int
		retryAfter  string
		wantErr     bool
		wantWaits   []time.Duration
		wantRetries string
	}{
		{"503 with Retry-After is retried after that wait", 2, http.StatusServiceUnavailable, "7", false, []time.Duration{7 * time.Second, 7 * time.Second}, "2 retries"},
		{"429 without Retry-After uses backoff", 1, http.StatusTooManyRequests, "", false, []time.Duration{time.Millisecond}, "1 retry"},
		{"404 is not retried", 1, http.StatusNotFound, "", true, nil, "0 retries"},
		{"repeated 500 gives up after the last attempt", maxAttempts, http.StatusInternalServerError, "", true, []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}, "4 retries"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := &fakeBodhi{}
			fake.add(fakeUpdate("FEDORA-2026-a", "security", "high", "2026-12-08 01:30:50", []string{"curl-8.18.0-9.fc44"}, ""))
			failed := 0
			fake.fail = func(fakeRequest) (int, string) {
				if failed < c.failures {
					failed++
					return c.status, c.retryAfter
				}
				return 0, ""
			}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			pool, waits := testPool(srv, 2)
			updates, err := pool.fetchPage(context.Background(), 44, "", 1, time.Time{})
			if (err != nil) != c.wantErr {
				t.Fatalf("fetchPage error = %v, want error %v", err, c.wantErr)
			}
			if !c.wantErr && (len(updates) != 1 || updates[0].Alias != "FEDORA-2026-a") {
				t.Errorf("fetchPage = %d updates; want FEDORA-2026-a", len(updates))
			}
			if !reflect.DeepEqual(*waits, c.wantWaits) {
				t.Errorf("waits = %v, want %v", *waits, c.wantWaits)
			}
			if stats := pool.Stats(); !strings.HasSuffix(stats, c.wantRetries) {
				t.Errorf("Stats() = %q, want suffix %q", stats, c.wantRetries)
			}
		})
	}
}

func TestFetchPageRetriesTruncatedBody(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			if _, err := w.Write([]byte(`{"updates": [{"alias": "FEDORA`)); err != nil {
				t.Errorf("write: %v", err)
			}
			return
		}
		writeJSON(w, map[string]any{"updates": []any{}, "page": 1, "pages": 1})
	}))
	defer srv.Close()
	pool, _ := testPool(srv, 1)
	if _, err := pool.fetchPage(context.Background(), 44, "", 1, time.Time{}); err != nil {
		t.Fatalf("fetchPage: %v", err)
	}
	if calls != 2 {
		t.Errorf("calls = %d, want 2", calls)
	}
}

func TestFetchPageQuery(t *testing.T) {
	cases := []struct {
		name      string
		typ       string
		since     time.Time
		wantSince string
	}{
		{"full sync has no pushed_since", "", time.Time{}, ""},
		{"security part filters on type", "security", time.Time{}, ""},
		{"incremental sync sends UTC pushed_since", "", time.Date(2026, 12, 7, 2, 0, 0, 0, time.FixedZone("CET", 3600)), "2026-12-07T01:00:00"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := &fakeBodhi{}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			pool, _ := testPool(srv, 1)
			if _, err := pool.fetchPage(context.Background(), 44, c.typ, 3, c.since); err != nil {
				t.Fatalf("fetchPage: %v", err)
			}
			q := fake.requests[0].q
			if q.Get("pushed_since") != c.wantSince || q.Get("type") != c.typ || q.Get("releases") != "F44" || q.Get("status") != "stable" || q.Get("page") != "3" || q.Get("rows_per_page") != "100" {
				t.Errorf("query = %v", q)
			}
		})
	}
}

func TestFetchFeedPage(t *testing.T) {
	fake := &fakeBodhi{}
	fake.add(fakeUpdate("FEDORA-2026-a", "enhancement", "unspecified", "2026-12-08 01:30:50", []string{"glibc-2.43-7.fc44"}, "Auto-sync with upstream: fixes cve-2026-5435."))
	fake.add(fakeUpdate("FEDORA-2026-b", "bugfix", "unspecified", "2026-12-08 01:30:50", []string{"kwin-6.6.3-2.fc43"}, "Fix a crash"))
	fake.add(fakeUpdate("FEDORA-2026-c", "unspecified", "unspecified", "2026-12-08 01:30:50", []string{"perl-HTML-Parser-3.85-1.fc44"}, "<p>SECURITY FIX: CVE-2026-8829 & more</p>"))
	srv := httptest.NewServer(fake)
	defer srv.Close()
	pool, _ := testPool(srv, 1)
	all, named, err := pool.fetchFeedPage(context.Background(), 44, 1)
	if err != nil {
		t.Fatalf("fetchFeedPage: %v", err)
	}
	if want := []string{"FEDORA-2026-c", "FEDORA-2026-a"}; !reflect.DeepEqual(named, want) {
		t.Errorf("fetchFeedPage named = %v, want %v", named, want)
	}
	if want := []string{"FEDORA-2026-c", "FEDORA-2026-b", "FEDORA-2026-a"}; !reflect.DeepEqual(all, want) {
		t.Errorf("fetchFeedPage all = %v, want %v", all, want)
	}
	r := fake.requests[0]
	if r.path != "/rss/updates/" || r.q.Get("rows_per_page") != "1000" || r.q.Get("releases") != "F44" || r.q.Get("status") != "stable" {
		t.Errorf("request = %s %v", r.path, r.q)
	}
}

func TestFetchAliases(t *testing.T) {
	fake := &fakeBodhi{}
	for _, a := range []string{"FEDORA-2026-a", "FEDORA-2026-b", "FEDORA-2026-c"} {
		fake.add(fakeUpdate(a, "bugfix", "unspecified", "2026-12-08 01:30:50", []string{"pkg-1-1.fc44"}, ""))
	}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	pool, _ := testPool(srv, 1)
	updates, err := pool.fetchAliases(context.Background(), []string{"FEDORA-2026-a", "FEDORA-2026-c"})
	if err != nil {
		t.Fatalf("fetchAliases: %v", err)
	}
	var got []string
	for _, u := range updates {
		got = append(got, u.Alias)
	}
	if want := []string{"FEDORA-2026-c", "FEDORA-2026-a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("fetchAliases = %v, want %v", got, want)
	}
}

func TestSyncReleases(t *testing.T) {
	fake := &fakeBodhi{releases: []map[string]any{
		{"name": "EPEL-10.3", "id_prefix": "FEDORA-EPEL", "state": "current"},
		{"name": "ELN", "id_prefix": "FEDORA", "state": "pending"},
		{"name": "F41", "id_prefix": "FEDORA", "state": "archived"},
		{"name": "F43", "id_prefix": "FEDORA", "state": "archived"},
		{"name": "F42", "id_prefix": "FEDORA", "state": "archived"},
		{"name": "F44", "id_prefix": "FEDORA", "state": "current"},
		{"name": "F44F", "id_prefix": "FEDORA-FLATPAK", "state": "current"},
		{"name": "F45", "id_prefix": "FEDORA", "state": "current"},
		{"name": "F45C", "id_prefix": "FEDORA", "state": "current"},
		{"name": "F46", "id_prefix": "FEDORA", "state": "pending"},
		{"name": "F47", "id_prefix": "FEDORA", "state": "disabled"},
	}, releaseRows: 4}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	pool, _ := testPool(srv, 1)
	got, err := pool.SyncReleases(context.Background())
	if err != nil {
		t.Fatalf("SyncReleases: %v", err)
	}
	// Rawhide and the current releases, and of the archived ones only the newest.
	if want := []int{46, 45, 44, 43}; !reflect.DeepEqual(got, want) {
		t.Errorf("SyncReleases = %v, want %v", got, want)
	}
	if q := fake.requests[0].q; q.Get("exclude_archived") != "false" {
		t.Errorf("query = %v, want archived releases included", q)
	}
	if got := fake.pagesRequested("/releases/", "", ""); !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Errorf("release pages = %v, want all 3 pages of 4", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{"empty", "", 0},
		{"seconds", "30", 30 * time.Second},
		{"http date", now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		{"date in the past", now.Add(-time.Minute).Format(http.TimeFormat), 0},
		{"garbage", "soon", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseRetryAfter(c.value, now); got != c.want {
				t.Errorf("parseRetryAfter(%q) = %v, want %v", c.value, got, c.want)
			}
		})
	}
}

func TestPoolBoundsParallelRequests(t *testing.T) {
	release := make(chan struct{})
	arrived := make(chan struct{}, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		writeJSON(w, map[string]any{"updates": []any{}, "page": 1, "pages": 1})
	}))
	defer srv.Close()
	pool, _ := testPool(srv, 2)
	errs := make(chan error, 5)
	for page := 1; page <= 5; page++ {
		go func() {
			_, err := pool.fetchPage(context.Background(), 44, "", page, time.Time{})
			errs <- err
		}()
	}
	<-arrived
	<-arrived
	select {
	case <-arrived:
		t.Fatal("a third request started while two held the pool")
	case <-time.After(100 * time.Millisecond):
	}
	if s := pool.Stats(); !strings.HasPrefix(s, "Bodhi workers 2/2") {
		t.Errorf("Stats() = %q, want 2/2 workers busy", s)
	}
	close(release)
	for range 5 {
		if err := <-errs; err != nil {
			t.Errorf("fetchPage: %v", err)
		}
	}
}

func TestPoolPausesEveryRequestOn429(t *testing.T) {
	var mu sync.Mutex
	served := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served++
		first := served == 1
		mu.Unlock()
		if first {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		writeJSON(w, map[string]any{"updates": []any{}, "page": 1, "pages": 1})
	}))
	defer srv.Close()
	pool, _ := testPool(srv, 2)
	var waits []time.Duration
	release := make(chan struct{})
	pool.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	waitFor := func(n int) bool {
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			mu.Lock()
			got := len(waits)
			mu.Unlock()
			if got >= n {
				return true
			}
		}
		return false
	}
	errs := make(chan error, 2)
	fetch := func(page int) {
		_, err := pool.fetchPage(context.Background(), 44, "", page, time.Time{})
		errs <- err
	}
	go fetch(1)
	if !waitFor(1) {
		t.Fatal("the request answered with 429 did not wait")
	}
	go fetch(2)
	if !waitFor(2) {
		t.Fatal("a request started while the pool was paused")
	}
	mu.Lock()
	if served != 1 || !reflect.DeepEqual(waits, []time.Duration{30 * time.Second, 30 * time.Second}) {
		t.Errorf("served %d requests, waits %v; want 1 request and both waiting 30s", served, waits)
	}
	mu.Unlock()
	close(release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("fetchPage: %v", err)
		}
	}
}

func TestPoolKeepsAConnectionPerWorker(t *testing.T) {
	pool := NewPool("", 8)
	tr, ok := pool.client.Transport.(*http.Transport)
	if !ok || tr.MaxIdleConnsPerHost != 8 {
		t.Errorf("transport = %#v, want 8 idle connections per host", pool.client.Transport)
	}
}
