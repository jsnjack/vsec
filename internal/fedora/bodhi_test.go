package fedora

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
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
			fake.fail = func(url.Values) (int, string) {
				if failed < c.failures {
					failed++
					return c.status, c.retryAfter
				}
				return 0, ""
			}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			pool, waits := testPool(srv, 2)
			updates, pages, err := pool.fetchPage(context.Background(), 44, 1, time.Time{})
			if (err != nil) != c.wantErr {
				t.Fatalf("fetchPage error = %v, want error %v", err, c.wantErr)
			}
			if !c.wantErr && (len(updates) != 1 || pages != 1 || updates[0].Alias != "FEDORA-2026-a") {
				t.Errorf("fetchPage = %d updates, %d pages; want 1 update FEDORA-2026-a on 1 page", len(updates), pages)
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
	if _, _, err := pool.fetchPage(context.Background(), 44, 1, time.Time{}); err != nil {
		t.Fatalf("fetchPage: %v", err)
	}
	if calls != 2 {
		t.Errorf("calls = %d, want 2", calls)
	}
}

func TestFetchPageQuery(t *testing.T) {
	cases := []struct {
		name  string
		since time.Time
		want  string
	}{
		{"full sync has no pushed_since", time.Time{}, ""},
		{"incremental sync sends UTC pushed_since", time.Date(2026, 12, 7, 2, 0, 0, 0, time.FixedZone("CET", 3600)), "2026-12-07T01:00:00"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := &fakeBodhi{}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			pool, _ := testPool(srv, 1)
			if _, _, err := pool.fetchPage(context.Background(), 44, 3, c.since); err != nil {
				t.Fatalf("fetchPage: %v", err)
			}
			q := fake.requests[0]
			if q.Get("pushed_since") != c.want || q.Get("releases") != "F44" || q.Get("status") != "stable" || q.Get("page") != "3" || q.Get("rows_per_page") != "100" {
				t.Errorf("query = %v", q)
			}
		})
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
	}}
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
	if q := fake.requests[0]; q.Get("exclude_archived") != "false" {
		t.Errorf("query = %v, want archived releases included", q)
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
			_, _, err := pool.fetchPage(context.Background(), 44, page, time.Time{})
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
