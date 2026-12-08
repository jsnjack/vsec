package fedora

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/store"
)

// fakeBodhi serves /updates/ and /releases/ like Bodhi: stable updates newest
// first, filtered by pushed_since, 100 per page.
type fakeBodhi struct {
	mu       sync.Mutex
	updates  []map[string]any
	releases []map[string]any
	requests []url.Values
	// fail returns a status to answer instead of the page, or 0.
	fail func(q url.Values) (int, string)
}

func (f *fakeBodhi) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	f.requests = append(f.requests, q)
	if f.fail != nil {
		if status, retryAfter := f.fail(q); status != 0 {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(status)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/releases/":
		writeJSON(w, map[string]any{"releases": f.releases})
	case "/updates/":
		var since time.Time
		if s := q.Get("pushed_since"); s != "" {
			since, _ = time.Parse(pushedLayout, s)
		}
		var matching []map[string]any
		for _, u := range f.updates {
			pushed, _ := time.ParseInLocation(bodhiLayout, u["date_pushed"].(string), time.UTC)
			if u["release"].(map[string]any)["name"] == q.Get("releases") && !pushed.Before(since) {
				matching = append(matching, u)
			}
		}
		rpp, _ := strconv.Atoi(q.Get("rows_per_page"))
		page, _ := strconv.Atoi(q.Get("page"))
		pages := max(1, (len(matching)+rpp-1)/rpp)
		start := min((page-1)*rpp, len(matching))
		end := min(start+rpp, len(matching))
		writeJSON(w, map[string]any{"updates": matching[start:end], "page": page, "pages": pages, "rows_per_page": rpp, "total": len(matching)})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		panic(err)
	}
}

// pagesRequested lists the page numbers requested with the given pushed_since.
func (f *fakeBodhi) pagesRequested(since string) []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []int
	for _, q := range f.requests {
		if q.Get("page") != "" && q.Get("pushed_since") == since {
			n, _ := strconv.Atoi(q.Get("page"))
			out = append(out, n)
		}
	}
	return out
}

func (f *fakeBodhi) add(u map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Newest first, as Bodhi lists them.
	f.updates = append([]map[string]any{u}, f.updates...)
}

type bug struct {
	title    string
	security bool
}

func fakeUpdate(alias, typ, severity, pushed string, nvrs []string, notes string, bugs ...bug) map[string]any {
	var builds []map[string]any
	for _, nvr := range nvrs {
		builds = append(builds, map[string]any{"nvr": nvr, "epoch": 0, "type": "rpm", "signed": true})
	}
	var bs []map[string]any
	for i, b := range bugs {
		bs = append(bs, map[string]any{"bug_id": 1000 + i, "title": b.title, "security": b.security})
	}
	return map[string]any{
		"alias": alias, "type": typ, "status": "stable", "severity": severity,
		"title": nvrs[0], "notes": notes, "url": "https://bodhi.example/updates/" + alias,
		"date_pushed": pushed, "date_stable": pushed, "date_modified": pushed, "date_submitted": pushed,
		"release":  map[string]any{"name": "F44", "version": "44", "id_prefix": "FEDORA"},
		"builds":   builds,
		"bugs":     bs,
		"comments": []map[string]any{{"text": "works for me"}},
	}
}

// testPool returns a pool for srv that retries without waiting and records waits.
func testPool(srv *httptest.Server, workers int) (*Pool, *[]time.Duration) {
	p := NewPool(srv.URL, workers)
	var mu sync.Mutex
	var waits []time.Duration
	p.backoff = func(int) time.Duration { return time.Millisecond }
	p.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		return ctx.Err()
	}
	return p, &waits
}

func testStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "secscan.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := Migrate(ctx, st.DB()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return st
}

// progressRecorder implements datasync.Progress.
type progressRecorder struct {
	mu    sync.Mutex
	last  [2]int
	calls int
}

func (p *progressRecorder) Status(string) {}
func (p *progressRecorder) Progress(done, total int, _ string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last = [2]int{done, total}
	p.calls++
}
