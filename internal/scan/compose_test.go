package scan

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"
)

// cleanRepo makes a committed repository with one lockfile.
func cleanRepo(t *testing.T, productFile string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(dir, "requirements.txt"), "requests==2.32.4\n")
	if productFile != "" {
		writeFile(t, filepath.Join(dir, config.RepoFile), productFile)
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "first")
	return dir
}

func TestSaveAsRefuses(t *testing.T) {
	ctx := context.Background()
	clean := cleanRepo(t, "")
	dirty := cleanRepo(t, "")
	writeFile(t, filepath.Join(dirty, "requirements.txt"), "requests==2.0.0\n")
	other := cleanRepo(t, "product = \"app\"\n")
	skipped := cleanRepo(t, "")
	git(t, skipped, "update-index", "--skip-worktree", "requirements.txt")
	writeFile(t, filepath.Join(skipped, "requirements.txt"), "requests==2.0.0\n")
	writeFile(t, filepath.Join(clean, "sub", "x.txt"), "x\n")
	git(t, clean, "add", ".")
	git(t, clean, "commit", "-q", "-m", "sub")
	dir := func(p string) target.Target { return target.Target{Kind: target.Directory, Input: p} }

	tagged := inventory.NewArchive(t.TempDir())
	if err := tagged.SaveRelease(inventory.ReleaseRecord{Product: "shop", Release: "v1", Commit: strings.Repeat("a", 40), Scanned: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		archive *inventory.Archive
		targets []target.Target
		wantErr string
	}{
		{"two directories", nil, []target.Target{dir(clean), dir(other)}, "takes one source"},
		{"a directory and a repository", nil, []target.Target{dir(clean), {Kind: target.Repo, Input: "github.com/a/b@v1", Repo: "github.com/a/b", Ref: "v1"}}, "takes one source"},
		{"uncommitted changes", nil, []target.Target{dir(dirty)}, "has 1 changed file;"},
		{"a change git status does not show", nil, []target.Target{dir(skipped)}, "has 1 file hidden from git status"},
		{"a subdirectory", nil, []target.Target{dir(filepath.Join(clean, "sub"))}, "is a subdirectory"},
		{"not a repository", nil, []target.Target{dir(t.TempDir())}, "is not in a git repository"},
		{"a clone of another product", nil, []target.Target{dir(other)}, "names product app in .vsec.toml, not shop"},
		{"a release saved at another commit", tagged, []target.Target{dir(clean)}, "is saved already, at commit aaaaaaa"},
		{"an image directory", nil, []target.Target{{Kind: target.Local, Input: "oci-dir:/tmp/x"}}, "cannot be saved with --as"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			archive := tt.archive
			if archive == nil {
				archive = inventory.NewArchive(t.TempDir())
			}
			env := &Env{Config: &config.Config{}, Archive: archive, Display: display.New(io.Discard), Cwd: t.TempDir(), CacheDir: t.TempDir()}
			_, err := SaveAs(ctx, env, nil, tt.targets, "shop", "v1")
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("SaveAs error %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestSameParts(t *testing.T) {
	a := inventory.ReleaseRecord{Source: "source:shop@c", Images: []inventory.ReleaseImage{{Name: "web", Digest: "sha256:1"}}, Artifacts: []inventory.ReleaseArtifact{{Name: "cli", Inventory: "artifact:sha256:2"}}}
	b := a
	b.Images = []inventory.ReleaseImage{{Name: "web (renamed)", Digest: "sha256:1"}}
	if !sameParts(a, b) {
		t.Error("the same inventories under other names should be the same parts")
	}
	b.Artifacts = nil
	if sameParts(a, b) {
		t.Error("a missing artifact should differ")
	}
}

func TestArtifactPartSBOM(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "shop.cdx.json")
	writeFile(t, path, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
		`{"type":"library","bom-ref":"a","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}`)
	st, err := store.Open(ctx, filepath.Join(dir, "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	env := &Env{Config: &config.Config{}, Archive: inventory.NewArchive(filepath.Join(dir, "archive")), Store: st, Display: display.New(io.Discard)}
	tg := target.Target{Kind: target.SBOM, Input: path}
	m, err := artifactPart(ctx, env, tg)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != inventory.KindArtifact || m.Location != "shop.cdx.json" || !strings.HasPrefix(m.ID, "artifact:sha256:") || m.Refs[0] != path {
		t.Errorf("manifest %+v", m)
	}
	u, err := unitFromManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Packages) != 1 || u.Packages[0].Name != "lodash" {
		t.Errorf("packages %+v, want lodash", u.Packages)
	}
	again, err := artifactPart(ctx, env, tg)
	if err != nil || again.ID != m.ID {
		t.Fatalf("second read: %v, %v; want the stored %s", again, err, m.ID)
	}
	if read, err := env.Archive.Read(m.ID); err != nil || read == nil || read.ID != m.ID {
		t.Fatalf("Archive.Read(%s) = %v, %v", m.ID, read, err)
	}
}

func TestArtifactName(t *testing.T) {
	cases := map[target.Target]string{
		{Kind: target.Local, Input: "podman:localhost/shop-web:dev"}:                                "shop-web",
		{Kind: target.Local, Input: "oci-archive:/tmp/build/web.tar"}:                               "web.tar",
		{Kind: target.File, Input: "/tmp/dist/shop_linux_amd64"}:                                    "shop_linux_amd64",
		{Kind: target.SBOM, Input: "/tmp/sboms/worker.spdx.json"}:                                   "worker.spdx.json",
		{Kind: target.Local, Input: "docker:ghcr.io/acme/worker@sha256:" + strings.Repeat("a", 64)}: "worker",
	}
	for tg, want := range cases {
		if got := artifactName(tg); got != want {
			t.Errorf("artifactName(%s) = %q, want %q", tg.Input, got, want)
		}
	}
}

// An inventory in the archive but not in the store, left by a scan stopped
// between the two, is listed again before its findings are recorded.
func TestIndexManifests(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	env := &Env{Archive: inventory.NewArchive(filepath.Join(dir, "archive")), Store: st}
	m, err := env.Archive.SaveImage(ctx, inventory.Manifest{Digest: "sha256:" + strings.Repeat("c", 64), Location: "web"}, map[string][]byte{inventory.SBOMFile: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	listed := func() int {
		invs, err := st.Inventories(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(invs)
	}
	if n := listed(); n != 0 {
		t.Fatalf("store lists %d inventories before, want 0", n)
	}
	for range 2 {
		if err := indexManifests(ctx, env, []*inventory.Manifest{m}); err != nil {
			t.Fatal(err)
		}
	}
	if n := listed(); n != 1 {
		t.Errorf("store lists %d inventories, want 1", n)
	}
}
