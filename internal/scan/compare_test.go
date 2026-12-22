package scan

import (
	"context"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/crane"
	ggcrname "github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/engine/enginetest"
	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"
)

// pushPython writes an image that has one Python package installed.
func (r *testRegistry) pushPython(t *testing.T, repoTag, name, version string) {
	t.Helper()
	img, err := crane.Image(map[string][]byte{
		"usr/lib/python3/site-packages/" + name + "-" + version + ".dist-info/METADATA": []byte("Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n"),
	})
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
}

// scanEnv is an environment with its own store, archive and caches, and a
// Grype database of vulns.
func scanEnv(t *testing.T, vulns ...enginetest.Vuln) (*Env, *Data) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	enginetest.WriteDB(t, engine.DBDir(dir), vulns...)
	db, err := engine.OpenDB(engine.DBDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	snap := &store.Snapshot{}
	if err := st.RecordSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	d := &Data{Snapshot: snap, Grype: db, Fedora: fedora.NewMatcher(st.DB()), store: st, missing: map[int]bool{}, govulns: make(chan struct{}, Workers)}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return &Env{Config: &config.Config{}, Store: st, Archive: inventory.NewArchive(filepath.Join(dir, "archive")), Registry: registry.New(filepath.Join(dir, "layers")),
		CacheDir: filepath.Join(dir, "cache"), Display: display.New(io.Discard)}, d
}

// vsec diff --base reads the base images of the merge base as it reads the
// branch's, so an unchanged branch adds nothing, a changed FROM line shows
// its difference, and a tag that moves between the two scans is none.
func TestComparisonReadsBaseImagesOnBothSides(t *testing.T) {
	ctx := context.Background()
	const from = "Containerfile"
	cases := []struct {
		name    string
		change  func(t *testing.T, dir, host string) // what the branch changes
		between func(t *testing.T, reg *testRegistry)
		want    []string // change and id
		inB     string   // a base image B read
	}{
		{"an unchanged branch", nil, nil, []string{"open CVE-2026-1", "open CVE-2026-3"}, "shop/base:1"},
		{"an uncommitted file", func(t *testing.T, dir, _ string) { writeFile(t, filepath.Join(dir, "README"), "x") }, nil,
			[]string{"open CVE-2026-1", "open CVE-2026-3"}, "shop/base:1"},
		{"a changed FROM line", func(t *testing.T, dir, host string) {
			writeFile(t, filepath.Join(dir, from), "FROM "+host+"/shop/base:2\n")
		}, nil, []string{"fixed CVE-2026-1", "new CVE-2026-2", "open CVE-2026-3"}, "shop/base:2"},
		{"a changed lockfile", func(t *testing.T, dir, _ string) {
			writeFile(t, filepath.Join(dir, "requirements.txt"), "applib==2.0.0\nextralib==1.0.0\n")
		}, nil, []string{"fixed CVE-2026-3", "new CVE-2026-4", "open CVE-2026-1"}, "shop/base:1"},
		{"a tag that moves between the scans", nil, func(t *testing.T, reg *testRegistry) {
			reg.pushPython(t, "shop/base:1", "newlib", "1.0.0")
		}, []string{"open CVE-2026-1", "open CVE-2026-3"}, "shop/base:1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			env, d := scanEnv(t,
				enginetest.Vuln{ID: "CVE-2026-1", Ecosystem: "python", Package: "oldlib", Fixed: "2.0.0"},
				enginetest.Vuln{ID: "CVE-2026-2", Ecosystem: "python", Package: "newlib", Fixed: "2.0.0"},
				enginetest.Vuln{ID: "CVE-2026-3", Ecosystem: "python", Package: "applib", Fixed: "2.0.0"},
				enginetest.Vuln{ID: "CVE-2026-4", Ecosystem: "python", Package: "extralib", Fixed: "2.0.0"})
			reg := newTestRegistry(t)
			reg.pushPython(t, "shop/base:1", "oldlib", "1.0.0")
			reg.pushPython(t, "shop/base:2", "newlib", "1.0.0")
			dir := t.TempDir()
			git(t, dir, "init", "-q", "-b", "main")
			git(t, dir, "remote", "add", "origin", "https://git.example.com/acme/shop.git")
			writeFile(t, filepath.Join(dir, "requirements.txt"), "applib==1.0.0\n")
			writeFile(t, filepath.Join(dir, from), "FROM "+reg.host+"/shop/base:1\n")
			git(t, dir, "add", ".")
			git(t, dir, "commit", "-q", "-m", "first")
			if c.change != nil {
				c.change(t, dir, reg.host)
			}
			a, err := MergeBase(ctx, dir, "main")
			if err != nil {
				t.Fatal(err)
			}
			b := target.Target{Kind: target.Directory, Input: dir}
			sides := NewComparison(a, b)
			outA, err := sides.Run(ctx, env, d, a)
			if err != nil {
				t.Fatal(err)
			}
			if c.between != nil {
				c.between(t, reg)
			}
			outB, err := sides.Run(ctx, env, d, b)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ch := range report.Compare(outA.Findings, outB.Findings, outA.Versions, outB.Versions) {
				got = append(got, ch.Kind+" "+ch.ID)
			}
			slices.Sort(got)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("changes %q, want %q", got, c.want)
			}
			for side, out := range map[string]*Outcome{"A": outA, "B": outB} {
				want := c.inB
				if side == "A" {
					want = "shop/base:1"
				}
				if !slices.ContainsFunc(out.Files, func(f report.File) bool { return f.Ecosystem == "image" && strings.HasSuffix(f.Path, want) }) {
					t.Errorf("side %s lists the files %+v, want the base image %s", side, out.Files, want)
				}
			}
		})
	}
}

// A base image that cannot be read is recorded on each side that names it, so
// that vsec diff does not take the comparison for complete.
func TestComparisonRecordsUnreadBaseImages(t *testing.T) {
	ctx := context.Background()
	env, d := scanEnv(t)
	reg := newTestRegistry(t)
	reg.pushPython(t, "shop/base:1", "oldlib", "1.0.0")
	good, missing := reg.host+"/shop/base:1", reg.host+"/shop/base:2"
	for _, c := range []struct {
		name, a, b   string // the base image of each side
		wantA, wantB []string
	}{
		{"both read", good, good, nil, nil},
		{"only B's is unread", good, missing, nil, []string{missing}},
		{"only A's is unread", missing, good, []string{missing}, nil},
		{"both are unread", missing, missing, []string{missing}, []string{missing}},
		{"a variable without a default", good, "${BASE_IMAGE}", nil, nil},
		{"a local image that is not looked up", good, "app-base", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			git(t, dir, "init", "-q", "-b", "main")
			git(t, dir, "remote", "add", "origin", "https://git.example.com/acme/shop.git")
			writeFile(t, filepath.Join(dir, "requirements.txt"), "applib==1.0.0\n")
			writeFile(t, filepath.Join(dir, "Containerfile"), "FROM "+c.a+"\n")
			git(t, dir, "add", ".")
			git(t, dir, "commit", "-q", "-m", "first")
			writeFile(t, filepath.Join(dir, "Containerfile"), "FROM "+c.b+"\n")
			a, err := MergeBase(ctx, dir, "main")
			if err != nil {
				t.Fatal(err)
			}
			b := target.Target{Kind: target.Directory, Input: dir}
			sides := NewComparison(a, b)
			outA, err := sides.Run(ctx, env, d, a)
			if err != nil {
				t.Fatal(err)
			}
			outB, err := sides.Run(ctx, env, d, b)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(outA.UnreadBases, c.wantA) || !slices.Equal(outB.UnreadBases, c.wantB) {
				t.Errorf("unread base images: A %q, B %q; want %q and %q", outA.UnreadBases, outB.UnreadBases, c.wantA, c.wantB)
			}
			if want := strings.Contains(c.b, "$"); len(outA.UnresolvedBases) != 0 || slices.Contains(outB.UnresolvedBases, c.b) != want {
				t.Errorf("unresolved base images: A %q, B %q; want %q in B = %v", outA.UnresolvedBases, outB.UnresolvedBases, c.b, want)
			}
			// A scan of several targets keeps what one of them misses.
			all, err := RunAll(ctx, env, d, []target.Target{b, b})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(all.UnreadBases, c.wantB) {
				t.Errorf("unread base images of two targets: %q, want %q", all.UnreadBases, c.wantB)
			}
		})
	}
}

// A repository's base images are read only as a side beside a directory: a
// scan of REPO@REF alone, and the comparison of two, leave them out.
func TestComparisonRepoBases(t *testing.T) {
	repo, dir, images := target.Target{Kind: target.Repo}, target.Target{Kind: target.Directory}, target.Target{Kind: target.Images}
	for _, c := range []struct {
		name string
		c    *Comparison
		want bool
	}{
		{"no comparison", nil, false},
		{"a repository and a directory", NewComparison(repo, dir), true},
		{"a directory and a repository", NewComparison(dir, repo), true},
		{"two repositories", NewComparison(repo, repo), false},
		{"a repository and images", NewComparison(repo, images), false},
	} {
		if got := c.c.readsRepoBases(); got != c.want {
			t.Errorf("%s: reads the repository's base images = %v, want %v", c.name, got, c.want)
		}
	}
}
