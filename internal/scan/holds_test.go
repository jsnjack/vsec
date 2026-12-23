package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/store"
)

// A vulnerabilities.db copied from another machine is used at once only for
// the data that came with it or that this machine has in the same version.
func TestHolds(t *testing.T) {
	ctx := context.Background()
	cache := t.TempDir()
	index := filepath.Join(cache, "govulndb", "db-1", "index")
	if err := os.MkdirAll(index, 0o700); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{
		filepath.Join(index, "db.json"):             `{"modified":"2026-12-20T10:00:00Z"}`,
		filepath.Join(cache, "govulndb", "current"): "db-1\n",
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	holds := Holds(cache)
	tests := []struct {
		name string
		src  store.SourceState
		want bool
	}{
		{"the same Go database", store.SourceState{Name: "govulndb", Version: "2026-12-20T10:00:00Z"}, true},
		{"another Go database", store.SourceState{Name: "govulndb", Version: "2026-12-21T10:00:00Z"}, false},
		{"no Grype database here", store.SourceState{Name: "grype-db", Version: "sha256:aa"}, false},
		{"a Fedora release, which is in the file", store.SourceState{Name: "fedora-44", Version: "x"}, true},
		{"trackers of every package scanned here", store.SourceState{Name: "fedora-trackers", Version: "x"}, true},
	}
	for _, tt := range tests {
		if got, err := holds(ctx, st, tt.src); err != nil || got != tt.want {
			t.Errorf("%s: %v, %v; want %v", tt.name, got, err, tt.want)
		}
	}
	if err := st.MetFedora(ctx, []string{"curl"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, err := holds(ctx, st, store.SourceState{Name: "fedora-trackers", Version: "x"}); err != nil || got {
		t.Errorf("trackers without a package scanned here: %v, %v; want false", got, err)
	}
}
