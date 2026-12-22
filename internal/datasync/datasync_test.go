package datasync

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/store"
)

// fakeSource returns res and err, after calling before when it is set.
type fakeSource struct {
	id     string
	res    Result
	err    error
	before func()
}

func (f fakeSource) ID() string    { return f.id }
func (f fakeSource) Label() string { return f.id }
func (f fakeSource) Sync(context.Context, Progress) (Result, error) {
	if f.before != nil {
		f.before()
	}
	return f.res, f.err
}

// optionalSource is a fakeSource that matching can do without.
type optionalSource struct{ fakeSource }

func (optionalSource) Optional() {}

var (
	lastRun  = time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	lastData = time.Date(2026, 12, 7, 1, 30, 0, 0, time.UTC)
	newData  = time.Date(2026, 12, 8, 1, 30, 0, 0, time.UTC)
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "vsec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return st
}

// recordPrevious records a snapshot as an earlier update left it.
func recordPrevious(t *testing.T, st *store.Store, sources ...store.SourceState) *store.Snapshot {
	t.Helper()
	snap := &store.Snapshot{Time: lastRun, Version: "1.0.0", Sources: sources}
	if err := st.RecordSnapshot(context.Background(), snap); err != nil {
		t.Fatalf("record previous snapshot: %v", err)
	}
	return snap
}

func run(t *testing.T, ctx context.Context, st *store.Store, sources ...Source) (Summary, error) {
	t.Helper()
	var out bytes.Buffer
	d := display.New(&out)
	sum, err := Run(ctx, st, sources, d, "1.1.0")
	if cerr := d.Close(); cerr != nil {
		t.Fatalf("close display: %v", cerr)
	}
	return sum, err
}

func TestRunRecordsEachSource(t *testing.T) {
	failure := WithFix(errors.New("connection reset"), "run vsec update again")
	previous := store.SourceState{Name: "fedora-44", CheckedAt: lastRun, DataTime: lastData, Version: "v1", Changed: true}
	cases := []struct {
		name     string
		previous []store.SourceState
		source   fakeSource
		want     store.SourceState
		checked  bool // CheckedAt is this run's time, not the previous one
		wantErr  bool
	}{
		{
			name:    "a source that synced is checked now",
			source:  fakeSource{id: "fedora-44", res: Result{Version: "v2", DataTime: newData, Changed: true}},
			want:    store.SourceState{Name: "fedora-44", DataTime: newData, Version: "v2", Changed: true},
			checked: true,
		},
		{
			name:     "a failed source keeps its previous state with the error",
			previous: []store.SourceState{previous},
			source:   fakeSource{id: "fedora-44", err: failure},
			want:     store.SourceState{Name: "fedora-44", CheckedAt: lastRun, DataTime: lastData, Version: "v1", Error: "connection reset"},
			wantErr:  true,
		},
		{
			name:     "a source that failed after writing data records the version it now holds",
			previous: []store.SourceState{previous},
			source:   fakeSource{id: "fedora-44", res: Result{Version: "v2", DataTime: newData}, err: failure},
			want:     store.SourceState{Name: "fedora-44", CheckedAt: lastRun, DataTime: newData, Version: "v2", Error: "connection reset"},
			wantErr:  true,
		},
		{
			name:    "a source that fails on its first update stays never checked",
			source:  fakeSource{id: "fedora-44", err: failure},
			want:    store.SourceState{Name: "fedora-44", Error: "connection reset"},
			wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			st := testStore(t)
			if len(c.previous) > 0 {
				recordPrevious(t, st, c.previous...)
			}
			started := time.Now()
			sum, err := run(t, ctx, st, c.source)
			if (err != nil) != c.wantErr {
				t.Fatalf("Run error = %v, want error %v", err, c.wantErr)
			}
			if c.wantErr && (sum.Failed != 1 || !errors.Is(err, failure)) {
				t.Errorf("Run = %+v, %v; want one failed source and its error", sum, err)
			}
			latest, err := st.LatestSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if latest == nil || sum.Snapshot == nil || latest.ID != sum.Snapshot.ID {
				t.Fatalf("snapshot %+v not recorded as %+v", sum.Snapshot, latest)
			}
			got := latest.Source(c.source.id)
			if got == nil {
				t.Fatalf("snapshot lacks %s: %+v", c.source.id, latest.Sources)
			}
			if c.checked {
				if got.CheckedAt.Before(started.Truncate(time.Second)) {
					t.Errorf("CheckedAt = %v, want this run's time", got.CheckedAt)
				}
				got.CheckedAt = time.Time{}
			}
			if *got != c.want {
				t.Errorf("state = %+v, want %+v", *got, c.want)
			}
		})
	}
}

// A source that matching can do without only warns when it fails, and the
// snapshot keeps its previous state with the error; any other still fails the
// run beside it.
func TestRunOptionalSourceFails(t *testing.T) {
	outage := errors.New("503 Service Unavailable")
	for _, c := range []struct {
		name       string
		grypeErr   error
		wantFailed int
	}{
		{"alone", nil, 0},
		{"beside a failed source", errors.New("bad checksum"), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := testStore(t)
			recordPrevious(t, st, store.SourceState{Name: "package-releases", CheckedAt: lastRun, DataTime: lastData, Version: "v1"})
			sum, err := run(t, context.Background(), st, fakeSource{id: "grype-db", res: Result{Version: "g2"}, err: c.grypeErr},
				optionalSource{fakeSource{id: "package-releases", err: outage}})
			if (err != nil) != (c.wantFailed > 0) || errors.Is(err, outage) {
				t.Errorf("Run error = %v, want only that of the other source: %v", err, c.grypeErr)
			}
			if sum.Failed != c.wantFailed || sum.Warned != 1 {
				t.Errorf("summary = %+v, want %d failed and 1 warned", sum, c.wantFailed)
			}
			want := store.SourceState{Name: "package-releases", CheckedAt: lastRun, DataTime: lastData, Version: "v1", Error: outage.Error()}
			if got := sum.Snapshot.Source("package-releases"); got == nil || *got != want {
				t.Errorf("state = %+v, want %+v", got, want)
			}
		})
	}
}

func TestRunKeepsSourcesNotRun(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	old := store.SourceState{Name: "fedora-41", CheckedAt: lastRun, DataTime: lastData, Version: "v41", Changed: true}
	recordPrevious(t, st, old)
	sum, err := run(t, ctx, st, fakeSource{id: "grype-db", res: Result{Version: "g2"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := sum.Snapshot.Source("fedora-41")
	old.Changed = false
	if got == nil || *got != old {
		t.Errorf("fedora-41 = %+v, want its previous state, unchanged: %+v", got, old)
	}
	if sum.Sources != 1 || sum.Changed != 0 {
		t.Errorf("summary = %+v, want one source run and none changed", sum)
	}
}

func TestRunCancelledRecordsNoSnapshot(t *testing.T) {
	st := testStore(t)
	previous := recordPrevious(t, st, store.SourceState{Name: "fedora-44", CheckedAt: lastRun, Version: "v1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sum, err := run(t, ctx, st,
		fakeSource{id: "grype-db", res: Result{Version: "g2", Changed: true}},
		fakeSource{id: "fedora-44", before: cancel, err: context.Canceled},
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want cancelled", err)
	}
	if sum.Snapshot != nil {
		t.Errorf("Run recorded snapshot %+v", sum.Snapshot)
	}
	latest, err := st.LatestSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || latest.ID != previous.ID {
		t.Errorf("latest snapshot = %+v, want the previous one, %d", latest, previous.ID)
	}
}
