package scan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	ggcrname "github.com/google/go-containerregistry/pkg/name"
	ggcrregistry "github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
)

// testRegistry is an in-process registry that records the paths it was asked
// for.
type testRegistry struct {
	host  string
	mu    sync.Mutex
	paths []string
}

func newTestRegistry(t *testing.T) *testRegistry {
	t.Helper()
	r := &testRegistry{}
	h := ggcrregistry.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.paths = append(r.paths, req.URL.Path)
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	r.host = strings.TrimPrefix(srv.URL, "http://")
	return r
}

// push writes a random image to repo:tag and returns its digest.
func (r *testRegistry) push(t *testing.T, repoTag string) string {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ggcrname.ParseReference(r.host + "/" + repoTag)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d.String()
}

// asked counts the requests so far whose path contains part.
func (r *testRegistry) asked(part string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, p := range r.paths {
		if strings.Contains(p, part) {
			n++
		}
	}
	return n
}

// A reference by a digest the archive holds is read from the archive without
// the registry, which may have deleted the image since.
func TestFetchImageByDigest(t *testing.T) {
	ctx := context.Background()
	reg := newTestRegistry(t)
	env := &Env{Archive: inventory.NewArchive(t.TempDir()), Registry: registry.New(t.TempDir()), Display: display.New(io.Discard)}
	saved := "sha256:" + strings.Repeat("c", 64)
	files := map[string][]byte{inventory.SBOMFile: syftJSON(t, releaseRPM), inventory.ThirdPartyFile: []byte(`{"vendor":"Fedora Project"}`), inventory.ChangelogCVEsFile: []byte(`{}`)}
	if _, err := env.Archive.SaveImage(ctx, inventory.Manifest{Digest: saved, Location: "web-production"}, files); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, ref string
		stored    bool
		asks      bool
	}{
		{"a saved digest", reg.host + "/shop/web@" + saved, true, false},
		{"a digest the archive lacks", reg.host + "/shop/web@sha256:" + strings.Repeat("d", 64), false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := reg.asked("/v2/")
			m, stored, err := fetchImage(ctx, env, c.ref, "web", env.Display.Task(c.name, "web"))
			if asked := reg.asked("/v2/") > before; asked != c.asks {
				t.Errorf("asked the registry = %v, want %v", asked, c.asks)
			}
			if !c.stored {
				if !errors.Is(err, registry.ErrNotFound) {
					t.Errorf("fetchImage error %v, want the registry's not found", err)
				}
				return
			}
			if err != nil || !stored || m == nil || m.Digest != saved || m.Location != "web" {
				t.Errorf("fetchImage = %+v, %v, %v; want the saved inventory named web", m, stored, err)
			}
		})
	}
}
