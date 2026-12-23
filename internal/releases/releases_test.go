package releases

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/store"
)

func TestIsPreRelease(t *testing.T) {
	for _, c := range []struct {
		ecosystem, version string
		want               bool
	}{
		{"npm", "3.0.0-alpha.0", true},
		{"npm", "3.0.0", false},
		{"npm", "4.24.0-lts", true}, // npm orders it below 4.24.0
		{"npm", "latest", false},
		{"python", "2.0.0b17", true},
		{"python", "4.3rc1", true},
		{"python", "1.4.0.dev10", true},
		{"python", "4.3.post1", false},
		{"go", "v1.2.0-rc.1", true},
		{"go", "v2.0.0+incompatible", false},
		{"go", "v0.0.0-20240701034020-0a1b2c3d4e5f", false}, // a commit
	} {
		if got := IsPreRelease(c.ecosystem, c.version); got != c.want {
			t.Errorf("IsPreRelease(%s, %q) = %v, want %v", c.ecosystem, c.version, got, c.want)
		}
	}
}

func TestFrom(t *testing.T) {
	for _, c := range []struct {
		name, ecosystem, lowest string
		versions, want          []string
	}{
		{"npm by number, not text", "npm", "3.0.0-alpha.0", []string{"3.10.0", "3.9.0", "3.0.0", "2.6.3"}, []string{"3.0.0", "3.9.0", "3.10.0"}},
		{"python", "python", "2.10.11rc1", []string{"3.0.0", "2.10.7", "2.10.11.post1"}, []string{"2.10.11.post1", "3.0.0"}},
		{"none above", "npm", "4.0.0-canary.34", []string{"3.9.0"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := From(c.ecosystem, c.versions, c.lowest); !reflect.DeepEqual(got, c.want) {
				t.Errorf("From = %q, want %q", got, c.want)
			}
		})
	}
}

// index is a stand-in for the three package indexes.
type index struct {
	mu      sync.Mutex
	answers map[string]string // path → body; a path it lacks is not found
	down    bool
	asked   []string
}

func (x *index) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.asked = append(x.asked, r.URL.EscapedPath())
	body, ok := x.answers[r.URL.EscapedPath()]
	switch {
	case x.down:
		http.Error(w, "down", http.StatusServiceUnavailable)
	case !ok:
		http.NotFound(w, r)
	default:
		if _, err := io.WriteString(w, body); err != nil {
			panic(err)
		}
	}
}

func (x *index) take() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := x.asked
	x.asked = nil
	slices.Sort(out)
	return out
}

// The source asks each index only about packages with a pre-release fix, keeps
// the stable versions pip and npm would install, asks again about a package
// without a stable fix the next day, and keeps its answers when an index fails.
func TestSync(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	x := &index{answers: map[string]string{
		"/widget":                      `{"versions":{"3.0.0":{},"3.0.0-alpha.0":{},"2.6.3":{},"3.10.0":{},"3.9.0":{}}}`,
		"/@acme%2Fui":                  `{"versions":{"1.0.0-beta.1":{}}}`,
		"/pypi/shop-lib/json":          `{"releases":{"2.0.0":[{"yanked":true}],"2.0.1":[{"yanked":false}],"2.0.2":[],"2.0.0b2":[{"yanked":false}]}}`,
		"/example.com/!mod/v2/@v/list": "v2.0.0-rc.1\nv2.1.0\nv2.0.0\n",
	}}
	srv := httptest.NewServer(x)
	defer srv.Close()
	fixes := []Fix{
		{"npm", "widget", []string{"3.0.0-alpha.0"}},
		{"npm", "@acme/ui", []string{"1.0.0-beta.1", "0.9.0"}},
		{"npm", "glob", []string{"13.0.7"}},
		{"python", "Shop_Lib", []string{"2.0.0b2"}},
		{"python", "gone", []string{"1.0a1"}},
		{"go", "example.com/Mod/v2", []string{"2.0.0-rc.1"}},
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	s := NewSource(st.DataDB(), URLs{NPM: srv.URL, PyPI: srv.URL, GoProxy: srv.URL}, func(context.Context) ([]Fix, error) { return fixes, nil })
	s.now, s.retryWait = func() time.Time { return now }, time.Millisecond
	task := display.New(io.Discard).Task(s.ID(), s.Label())

	first, err := s.Sync(ctx, task)
	if err != nil || !first.Changed {
		t.Fatalf("first sync: %+v, %v; want a change", first, err)
	}
	if want := []string{"/@acme%2Fui", "/example.com/!mod/v2/@v/list", "/pypi/gone/json", "/pypi/shop-lib/json", "/widget"}; !reflect.DeepEqual(x.take(), want) {
		t.Errorf("the first sync asked something else than %q", want)
	}
	for _, c := range []struct {
		ecosystem, name string
		want            []string
	}{
		{"npm", "widget", []string{"2.6.3", "3.0.0", "3.9.0", "3.10.0"}},
		{"npm", "@acme/ui", []string{}},
		{"npm", "glob", nil},
		{"python", "shop.lib", []string{"2.0.1"}},
		{"python", "gone", []string{}},
		{"go", "example.com/Mod/v2", []string{"v2.0.0", "v2.1.0"}},
	} {
		if got, err := Stable(ctx, st.DataDB(), c.ecosystem, c.name); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("Stable(%s %s) = %q, %v; want %q", c.ecosystem, c.name, got, err, c.want)
		}
	}

	now = now.Add(4 * time.Hour)
	if res, err := s.Sync(ctx, task); err != nil || res.Changed || res.Version != first.Version || len(x.take()) != 0 {
		t.Errorf("a sync 4 hours later: %+v, %v; want no request and no change", res, err)
	}

	now = now.Add(24 * time.Hour)
	x.down = true
	res, err := s.Sync(ctx, task)
	if err == nil || !strings.Contains(err.Error(), "2 of 2 packages could not be read") || res.Version != first.Version {
		t.Errorf("a sync while the indexes are down: %+v, %v; want an error and the data as it was", res, err)
	}
	x.take()

	x.down = false
	x.answers["/@acme%2Fui"] = `{"versions":{"1.0.0-beta.1":{},"1.0.0":{}}}`
	if res, err = s.Sync(ctx, task); err != nil || !res.Changed {
		t.Errorf("a sync after a stable release: %+v, %v; want a change", res, err)
	}
	if want := []string{"/@acme%2Fui", "/pypi/gone/json"}; !reflect.DeepEqual(x.take(), want) {
		t.Errorf("a day later the sync asked about others than those without a stable fix, %q", want)
	}
}

// serve starts a source over one npm package per name, whose index is h, with
// the stable version 1.0.0 stored for each a month and a day ago.
func serve(t *testing.T, h http.HandlerFunc, names ...string) (*Source, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	var fixes []Fix
	for _, n := range names {
		fixes = append(fixes, Fix{"npm", n, []string{"1.0.0-rc.1"}})
	}
	s := NewSource(st.DataDB(), URLs{NPM: srv.URL}, func(context.Context) ([]Fix, error) { return fixes, nil })
	s.retryWait = time.Millisecond
	now := time.Now()
	s.now = func() time.Time { return now.Add(-settledAge - 24*time.Hour) }
	for _, n := range names {
		if err := s.save(ctx, key{"npm", n}, []string{"1.0.0"}); err != nil {
			t.Fatal(err)
		}
	}
	s.now = func() time.Time { return now }
	return s, st
}

// Only 404 and 410 say that an index does not have a package. Any other
// refusal is an error and keeps the versions stored before.
func TestSyncKeepsVersionsOnRefusal(t *testing.T) {
	for _, c := range []struct {
		status  int
		gone    bool
		wantAsk int
	}{
		{http.StatusNotFound, true, 1},
		{http.StatusGone, true, 1},
		{http.StatusBadRequest, false, 1},
		{http.StatusUnauthorized, false, 1},
		{http.StatusForbidden, false, 1},
		{http.StatusRequestTimeout, false, attempts},
		{http.StatusUnavailableForLegalReasons, false, 1},
	} {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			var asked atomic.Int32
			s, st := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				asked.Add(1)
				w.WriteHeader(c.status)
			}, "widget")
			_, err := s.Sync(context.Background(), display.New(io.Discard).Task(s.ID(), s.Label()))
			if (err == nil) != c.gone {
				t.Errorf("Sync error = %v, want one = %v", err, !c.gone)
			}
			want := []string{"1.0.0"}
			if c.gone {
				want = []string{}
			}
			if got, err := Stable(context.Background(), st.DataDB(), "npm", "widget"); err != nil || !slices.Equal(got, want) {
				t.Errorf("stored versions = %q, %v; want %q", got, err, want)
			}
			if n := int(asked.Load()); n != c.wantAsk {
				t.Errorf("asked %d times, want %d", n, c.wantAsk)
			}
		})
	}
}

// An index that is down is given up after a few packages, so an outage does
// not hold up vsec update; one that refuses packages is asked about them all.
func TestSyncGivesUpOnOutage(t *testing.T) {
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("widget-%d", i)
	}
	for _, c := range []struct {
		name     string
		status   int
		min, max int // requests
	}{
		{"down", http.StatusServiceUnavailable, outageAfter * attempts, (outageAfter + workers) * attempts},
		{"refusing", http.StatusForbidden, len(names), len(names)},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked atomic.Int32
			s, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				asked.Add(1)
				w.WriteHeader(c.status)
			}, names...)
			_, err := s.Sync(context.Background(), display.New(io.Discard).Task(s.ID(), s.Label()))
			if err == nil || !strings.Contains(err.Error(), "200 of 200 packages could not be read, first: GET ") {
				t.Errorf("Sync error = %v, want all packages and the first answer", err)
			}
			if n := int(asked.Load()); n < c.min || n > c.max {
				t.Errorf("%d requests, want %d to %d", n, c.min, c.max)
			}
		})
	}
}
