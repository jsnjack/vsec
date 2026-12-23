package fedora

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/store"
)

// fakeBodhi serves /updates/, /rss/updates/ and /releases/ like Bodhi: updates
// newest first, filtered by release, status, type, pushed_since and alias.
type fakeBodhi struct {
	mu       sync.Mutex
	updates  []map[string]any
	releases []map[string]any
	requests []fakeRequest
	// releaseRows caps a page of /releases/ below the rows_per_page asked for.
	releaseRows int
	// fail returns a status to answer instead of the page, or 0.
	fail func(r fakeRequest) (int, string)
}

type fakeRequest struct {
	path string
	q    url.Values
}

func (f *fakeBodhi) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	req := fakeRequest{path: r.URL.Path, q: r.URL.Query()}
	q := req.q
	f.requests = append(f.requests, req)
	if f.fail != nil {
		if status, retryAfter := f.fail(req); status != 0 {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(status)
			return
		}
	}
	switch {
	case r.URL.Path == "/releases/":
		rpp := max(1, atoi(q.Get("rows_per_page")))
		if f.releaseRows > 0 {
			rpp = min(rpp, f.releaseRows)
		}
		page := max(1, atoi(q.Get("page")))
		start := min((page-1)*rpp, len(f.releases))
		end := min(start+rpp, len(f.releases))
		writeJSON(w, map[string]any{"releases": f.releases[start:end], "page": page, "pages": max(1, (len(f.releases)+rpp-1)/rpp), "total": len(f.releases)})
	case strings.HasPrefix(r.URL.Path, "/releases/"):
		for _, rel := range f.releases {
			if rel["name"] == strings.TrimPrefix(r.URL.Path, "/releases/") {
				writeJSON(w, rel)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	case r.URL.Path == "/updates/" || r.URL.Path == "/rss/updates/":
		matching := f.match(q)
		rpp, _ := strconv.Atoi(q.Get("rows_per_page"))
		page := max(1, atoi(q.Get("page")))
		pages := max(1, (len(matching)+rpp-1)/rpp)
		start := min((page-1)*rpp, len(matching))
		end := min(start+rpp, len(matching))
		if r.URL.Path == "/updates/" {
			writeJSON(w, map[string]any{"updates": matching[start:end], "page": page, "pages": pages, "rows_per_page": rpp, "total": len(matching)})
			return
		}
		writeRSS(w, matching[start:end])
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func (f *fakeBodhi) match(q url.Values) []map[string]any {
	var since time.Time
	if s := q.Get("pushed_since"); s != "" {
		since, _ = time.Parse(pushedLayout, s)
	}
	var out []map[string]any
	for _, u := range f.updates {
		at, _ := u["date_pushed"].(string)
		pushed, _ := time.ParseInLocation(bodhiLayout, at, time.UTC)
		switch {
		case q.Has("alias") && !slices.Contains(q["alias"], u["alias"].(string)):
		case q.Has("releases") && u["release"].(map[string]any)["name"] != q.Get("releases"):
		case q.Has("status") && !slices.Contains(q["status"], u["status"].(string)):
		case q.Has("type") && u["type"] != q.Get("type"):
		case pushed.Before(since):
		default:
			out = append(out, u)
		}
	}
	return out
}

// writeRSS renders updates as Bodhi's feed does: the title, a link ending in the
// alias, and the notes as HTML.
func writeRSS(w http.ResponseWriter, updates []map[string]any) {
	type item struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		Description string `xml:"description"`
	}
	var feed struct {
		XMLName xml.Name `xml:"rss"`
		Items   []item   `xml:"channel>item"`
	}
	for _, u := range updates {
		feed.Items = append(feed.Items, item{
			Title:       u["title"].(string),
			Link:        u["url"].(string),
			Description: "<h1>" + u["alias"].(string) + "</h1><p>" + u["notes"].(string) + "</p>",
		})
	}
	w.Header().Set("Content-Type", "application/rss+xml")
	if err := xml.NewEncoder(w).Encode(feed); err != nil {
		panic(err)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		panic(err)
	}
}

// pagesRequested lists the pages of stable updates requested of path with the
// given type and pushed_since, in the order they were requested.
func (f *fakeBodhi) pagesRequested(path, typ, since string) []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []int
	for _, r := range f.requests {
		if r.path == path && !slices.Contains(r.q["status"], "testing") && r.q.Get("rows_per_page") != "1" && r.q.Get("page") != "" && r.q.Get("type") == typ && r.q.Get("pushed_since") == since {
			out = append(out, atoi(r.q.Get("page")))
		}
	}
	return out
}

// aliasRequests lists the alias lists requested.
func (f *fakeBodhi) aliasRequests() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, r := range f.requests {
		if r.q.Has("alias") {
			out = append(out, r.q["alias"])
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
// Its clock moves only when it waits.
func testPool(srv *httptest.Server, workers int) (*Pool, *[]time.Duration) {
	p := NewPool(srv.URL, workers)
	var mu sync.Mutex
	var waits []time.Duration
	clock := syncNow
	p.backoff = func(int) time.Duration { return time.Millisecond }
	p.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	p.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waits = append(waits, d)
		clock = clock.Add(d)
		mu.Unlock()
		return ctx.Err()
	}
	return p, &waits
}

func testStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vsec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := Migrate(ctx, st.DataDB()); err != nil {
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
