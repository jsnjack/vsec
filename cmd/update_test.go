package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/store"
)

func TestFedoraReleases(t *testing.T) {
	bodhiDown := func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "gone", http.StatusNotFound) }
	bodhiUp := func(w http.ResponseWriter, _ *http.Request) {
		releases := []map[string]any{{"name": "F45", "id_prefix": "FEDORA", "state": "current"}}
		if err := json.NewEncoder(w).Encode(map[string]any{"releases": releases, "page": 1, "pages": 1}); err != nil {
			t.Errorf("encode releases: %v", err)
		}
	}
	cases := []struct {
		name      string
		bodhi     http.HandlerFunc
		synced    []string // Fedora sources of the previous snapshot
		wanted    []int    // releases a scan asked for
		closed    bool     // the store cannot be read
		want      []int
		wantErr   bool
		wantLines []string
	}{
		{name: "Bodhi's list and the releases scans asked for", bodhi: bodhiUp, wanted: []int{42},
			want: []int{45, 42}, wantLines: []string{"ok task=fedora-releases releases=45,42"}},
		{name: "without Bodhi's list, the releases synced before", bodhi: bodhiDown, synced: []string{"fedora-44", "grype-db"},
			want: []int{44}, wantLines: []string{`warning task=fedora-releases msg="Bodhi's release list failed; syncing the releases synced before:`}},
		{name: "without Bodhi's list, the releases scans asked for", bodhi: bodhiDown, wanted: []int{43},
			want: []int{43}, wantLines: []string{`warning task=fedora-releases msg="Bodhi's release list failed`}},
		{name: "without Bodhi's list on a fresh store, nothing to sync is an error", bodhi: bodhiDown,
			wantErr: true, wantLines: []string{`failed task=fedora-releases error="no Fedora release to sync: Bodhi's release list failed`}},
		{name: "a store error has its own warning and the task still says why it failed", bodhi: bodhiDown, closed: true,
			wantErr: true, wantLines: []string{`warning msg="list wanted Fedora releases:`, `failed task=fedora-releases error="no Fedora release to sync:`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			srv := httptest.NewServer(c.bodhi)
			defer srv.Close()
			st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vsec.db"))
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			if len(c.synced) > 0 {
				snap := &store.Snapshot{Time: time.Now()}
				for _, name := range c.synced {
					snap.Sources = append(snap.Sources, store.SourceState{Name: name, CheckedAt: time.Now()})
				}
				if err := st.RecordSnapshot(ctx, snap); err != nil {
					t.Fatal(err)
				}
			}
			for _, r := range c.wanted {
				if err := st.WantFedora(ctx, r); err != nil {
					t.Fatal(err)
				}
			}
			if c.closed {
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				defer func() {
					if err := st.Close(); err != nil {
						t.Errorf("close store: %v", err)
					}
				}()
			}
			var out bytes.Buffer
			d := display.New(&out)
			got, err := fedoraReleases(ctx, st, fedora.NewPool(srv.URL, 1), d)
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if (err != nil) != c.wantErr || !reflect.DeepEqual(got, c.want) {
				t.Errorf("fedoraReleases = %v, %v; want %v, error %v", got, err, c.want, c.wantErr)
			}
			for _, line := range c.wantLines {
				if !strings.Contains(out.String(), line) {
					t.Errorf("output lacks %q:\n%s", line, out.String())
				}
			}
		})
	}
}
