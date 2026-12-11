package govuln

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
)

type nopProgress struct{}

func (nopProgress) Status(string)             {}
func (nopProgress) Progress(int, int, string) {}

// fakeDB serves index/db.json and vulndb.zip for one database version.
type fakeDB struct {
	mu        sync.Mutex
	modified  time.Time
	entries   map[string]time.Time // id → modified
	zip       []byte               // served instead of a built archive when set
	failFirst int                  // answer 503 to this many requests first
	requests  map[string]int
}

func (f *fakeDB) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests[r.URL.Path]++
	if f.failFirst > 0 {
		f.failFirst--
		w.Header().Set("Retry-After", "0")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case "/index/db.json":
		writeTestJSON(w, map[string]time.Time{"modified": f.modified})
	case "/vulndb.zip":
		data := f.zip
		if data == nil {
			data = buildZip(f.modified, f.entries)
		}
		if _, err := w.Write(data); err != nil {
			panic(err)
		}
	default:
		http.NotFound(w, r)
	}
}

func writeTestJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		panic(err)
	}
}

func buildZip(modified time.Time, entries map[string]time.Time) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, v any) {
		w, err := zw.Create(name)
		if err != nil {
			panic(err)
		}
		if err := json.NewEncoder(w).Encode(v); err != nil {
			panic(err)
		}
	}
	add("index/db.json", map[string]time.Time{"modified": modified})
	var vulns []map[string]any
	for id, mod := range entries {
		vulns = append(vulns, map[string]any{"id": id, "modified": mod})
		add("ID/"+id+".json", map[string]any{"id": id, "modified": mod})
	}
	add("index/vulns.json", vulns)
	add("index/modules.json", []map[string]any{{"path": "stdlib", "vulns": vulns}})
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func zipWith(names ...string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write([]byte("{}")); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func day(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }

func TestMirrorSync(t *testing.T) {
	type step struct {
		name      string
		modified  time.Time
		entries   map[string]time.Time
		zip       []byte
		failFirst int
		wantErr   string
		wantText  string
		changed   bool
		wantDB    time.Time // modified time of the database CurrentDB must point at
		wantData  time.Time // the result's DataTime, when not modified
		wantZip   int       // vulndb.zip downloads so far
		wantDirs  int       // db-* directories on disk
	}
	base := map[string]time.Time{"GO-2026-0001": day(1), "GO-2026-0002": day(2)}
	newer := map[string]time.Time{"GO-2026-0001": day(1), "GO-2026-0002": day(4), "GO-2026-0003": day(4)}
	newest := map[string]time.Time{"GO-2026-0001": day(1), "GO-2026-0002": day(4), "GO-2026-0003": day(4), "GO-2026-0004": day(6)}
	steps := []step{
		{name: "first install", modified: day(2), entries: base, wantText: "2 entries", changed: true, wantDB: day(2), wantZip: 1, wantDirs: 1},
		{name: "unchanged skips the download", modified: day(2), entries: base, wantText: "unchanged", wantDB: day(2), wantZip: 1, wantDirs: 1},
		{name: "newer database counts changed entries", modified: day(4), entries: newer, wantText: "+2 entries", changed: true, wantDB: day(4), wantZip: 2, wantDirs: 2},
		{name: "corrupt archive keeps the current database", modified: day(5), zip: []byte("not a zip"), wantErr: "open vulndb.zip", wantDB: day(4), wantZip: 3, wantDirs: 2},
		{name: "archive without indexes keeps the current database", modified: day(5), zip: zipWith("index/db.json"), wantErr: "modified time", wantDB: day(4), wantZip: 4, wantDirs: 2},
		{name: "unsafe path is refused", modified: day(5), zip: zipWith("../escape.json"), wantErr: "unsafe path", wantDB: day(4), wantZip: 5, wantDirs: 2},
		{name: "busy server is retried and only two copies are kept", modified: day(6), entries: newest, failFirst: 2, wantText: "+1 entries", changed: true, wantDB: day(6), wantZip: 6, wantDirs: 2},
		{name: "an older published index keeps the installed database", modified: day(3), entries: base, wantText: "unchanged", wantDB: day(6), wantData: day(6), wantZip: 6, wantDirs: 2},
		{name: "an older archive behind a newer index keeps the installed database", modified: day(7), zip: buildZip(day(3), base), wantText: "unchanged", wantDB: day(6), wantData: day(6), wantZip: 7, wantDirs: 2},
	}
	srv := &fakeDB{requests: map[string]int{}}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	dir := t.TempDir()
	m := NewMirror(dir, ts.URL)
	m.retryWait = time.Millisecond
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			srv.mu.Lock()
			srv.modified, srv.entries, srv.zip, srv.failFirst = st.modified, st.entries, st.zip, st.failFirst
			srv.mu.Unlock()
			res, err := m.Sync(context.Background(), nopProgress{})
			switch {
			case st.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), st.wantErr) {
					t.Fatalf("Sync error = %v, want one containing %q", err, st.wantErr)
				}
			case err != nil:
				t.Fatalf("Sync: %v", err)
			default:
				if res.Text != st.wantText || res.Changed != st.changed {
					t.Errorf("Sync = %q changed=%v, want %q changed=%v", res.Text, res.Changed, st.wantText, st.changed)
				}
				wantData := st.modified
				if !st.wantData.IsZero() {
					wantData = st.wantData
				}
				if !res.DataTime.Equal(wantData) {
					t.Errorf("DataTime = %v, want %v", res.DataTime, wantData)
				}
			}
			cur, err := CurrentDB(dir)
			if err != nil {
				t.Fatalf("CurrentDB: %v", err)
			}
			info, err := validate(cur)
			if err != nil {
				t.Fatalf("current database invalid: %v", err)
			}
			if !info.Modified.Equal(st.wantDB) {
				t.Errorf("current database from %v, want %v", info.Modified, st.wantDB)
			}
			srv.mu.Lock()
			zips := srv.requests["/vulndb.zip"]
			srv.mu.Unlock()
			if zips != st.wantZip {
				t.Errorf("vulndb.zip downloaded %d times, want %d", zips, st.wantZip)
			}
			if got := countDirs(t, dir); got != st.wantDirs {
				t.Errorf("%d database directories, want %d", got, st.wantDirs)
			}
		})
	}
}

func countDirs(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if !strings.HasPrefix(e.Name(), dbPrefix) {
			t.Errorf("leftover directory %s", e.Name())
			continue
		}
		n++
	}
	return n
}

func TestCurrentDBMissing(t *testing.T) {
	tests := []struct {
		name  string
		setup func(dir string) error
	}{
		{name: "never synced", setup: func(string) error { return nil }},
		{name: "pointer to a removed directory", setup: func(dir string) error {
			return os.WriteFile(filepath.Join(dir, currentFile), []byte("db-gone\n"), 0o644)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := tt.setup(dir); err != nil {
				t.Fatal(err)
			}
			_, err := CurrentDB(dir)
			if err == nil {
				t.Fatal("CurrentDB succeeded without a database")
			}
			if fix := datasync.FixOf(err); fix != "run vsec update" {
				t.Errorf("fix = %q, want %q", fix, "run vsec update")
			}
		})
	}
}

func TestMirrorCancelled(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer ts.Close()
	m := NewMirror(t.TempDir(), ts.URL)
	m.retryWait = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := m.Sync(ctx, nopProgress{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Sync error = %v, want the context's", err)
	}
}
