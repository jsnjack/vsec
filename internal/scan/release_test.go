package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/config"
	"github.com/jsnjack/secscan/internal/datasync"
	"github.com/jsnjack/secscan/internal/inventory"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// productRepo makes a repository with two releases: v1 before .secscan.toml
// existed, and v2 with it.
func productRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "remote", "add", "origin", "git@github.com:example/app.git")
	writeFile(t, filepath.Join(dir, "images.txt"), "web\napi\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "v1")
	git(t, dir, "tag", "v1")
	writeFile(t, filepath.Join(dir, config.RepoFile), "product = \"app\"\nimage_names = \"images.txt\"\nimages = [\"registry.example.com/app/{name}:{commit}\"]\n")
	writeFile(t, filepath.Join(dir, "images.txt"), "web\napi\n# retired\nworker\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "v2")
	git(t, dir, "tag", "v2")
	// A later change on main must not affect the release.
	writeFile(t, filepath.Join(dir, "images.txt"), "web\n")
	git(t, dir, "commit", "-q", "-am", "after")
	return dir
}

func TestPlanRelease(t *testing.T) {
	ctx := context.Background()
	dir := productRepo(t)
	v1 := git(t, dir, "rev-parse", "v1^{commit}")
	v2 := git(t, dir, "rev-parse", "v2^{commit}")
	user := &config.Config{Products: map[string]config.UserProduct{
		"app": {Remote: "https://github.com/example/app", ImageNames: ptr("images.txt"), Images: []string{"registry.example.com/app/{name}:{version}"}},
	}}
	mirrored := &config.Config{Products: map[string]config.UserProduct{
		"app":   {Remote: "file://" + dir, ImageNames: ptr("images.txt"), Images: []string{"registry.example.com/app/{name}:{version}"}},
		"other": {Remote: "file://" + dir},
	}}
	tests := []struct {
		name       string
		cfg        *config.Config
		cwd        string // "" is the clone
		product    string
		tag        string
		wantCommit string
		wantImages []imageSpec
		wantErr    string
		wantFix    string
	}{
		{"settings at the release commit", &config.Config{}, "", "", "v2", v2, []imageSpec{
			{"web", "registry.example.com/app/web:" + v2}, {"api", "registry.example.com/app/api:" + v2}, {"worker", "registry.example.com/app/worker:" + v2},
		}, "", ""},
		{"user config covers releases before the file", user, "", "", "v1", v1, []imageSpec{
			{"web", "registry.example.com/app/web:1"}, {"api", "registry.example.com/app/api:1"},
		}, "", ""},
		{"product@version from outside any clone", mirrored, t.TempDir(), "app", "v1", v1, []imageSpec{
			{"web", "registry.example.com/app/web:1"}, {"api", "registry.example.com/app/api:1"},
		}, "", ""},
		{"product@version reads the release's own file", mirrored, t.TempDir(), "app", "v2", v2, []imageSpec{
			{"web", "registry.example.com/app/web:" + v2}, {"api", "registry.example.com/app/api:" + v2}, {"worker", "registry.example.com/app/worker:" + v2},
		}, "", ""},
		{"product@commit", mirrored, t.TempDir(), "app", v1, v1, []imageSpec{
			{"web", "registry.example.com/app/web:" + v1}, {"api", "registry.example.com/app/api:" + v1},
		}, "", ""},
		{"product without a remote, in its clone", &config.Config{}, "", "app", "v2", v2, nil, "", ""},
		{"the repository names another product", mirrored, t.TempDir(), "other", "v2", "", nil, "names product app, not other", ""},
		{"missing tag in the remote", mirrored, t.TempDir(), "app", "v9", "", nil, "has no tag v9", ""},
		{"product without a remote, elsewhere", &config.Config{Products: map[string]config.UserProduct{"app": {}}}, t.TempDir(), "app", "v1", "", nil, "has no remote", "set remote"},
		{"unknown product", &config.Config{}, "", "", "v1", "", nil, "no product settings", "add product"},
		{"missing tag", &config.Config{}, "", "", "v9", "", nil, "tag v9 not found", "git fetch --tags"},
		{"bare tag outside a clone", &config.Config{}, t.TempDir(), "", "v1", "", nil, "not in a git repository", "product@version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cwd := tt.cwd
			if cwd == "" {
				cwd = dir
			}
			env := &Env{Config: tt.cfg, Archive: inventory.NewArchive(t.TempDir()), Cwd: cwd, CacheDir: t.TempDir()}
			p, err := planRelease(ctx, env, tt.product, tt.tag, func(string) {})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(datasync.FixOf(err), tt.wantFix) {
					t.Fatalf("error %v (fix %q), want %q with fix %q", err, datasync.FixOf(err), tt.wantErr, tt.wantFix)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.commit != tt.wantCommit {
				t.Errorf("commit %s, want %s", p.commit, tt.wantCommit)
			}
			if tt.wantImages != nil && !reflect.DeepEqual(p.images, tt.wantImages) {
				t.Errorf("images %v, want %v", p.images, tt.wantImages)
			}
		})
	}
}

func TestExpandImages(t *testing.T) {
	v := config.Vars{Tag: "v1.4.2", Commit: strings.Repeat("c", 40)}
	tests := []struct {
		name      string
		templates []string
		names     []string
		want      []imageSpec
		wantErr   string
	}{
		{"one image named by its repository", []string{"ghcr.io/acme/shop:{version}"}, nil, []imageSpec{{"shop", "ghcr.io/acme/shop:1.4.2"}}, ""},
		{"names fill a template", []string{"r.example.com/p/{name}:{short}"}, []string{"web", "api"}, []imageSpec{
			{"web", "r.example.com/p/web:ccccccc"}, {"api", "r.example.com/p/api:ccccccc"},
		}, ""},
		{"same last part: whole repository", []string{"ghcr.io/a/app:{version}", "ghcr.io/b/app:{version}"}, nil, []imageSpec{
			{"ghcr.io/a/app", "ghcr.io/a/app:1.4.2"}, {"ghcr.io/b/app", "ghcr.io/b/app:1.4.2"},
		}, ""},
		{"a repeated reference counts once", []string{"ghcr.io/a/app:{version}", "ghcr.io/a/app:{version}"}, nil, []imageSpec{{"app", "ghcr.io/a/app:1.4.2"}}, ""},
		{"same repository twice", []string{"ghcr.io/a/app:{version}", "ghcr.io/a/app:{short}"}, nil, nil, "both reported as ghcr.io/a/app"},
		{"bad reference", []string{"ghcr.io/a/{name}:{version}"}, []string{"Bad Name"}, nil, "image ghcr.io/a/Bad Name:1.4.2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expandImages(tt.templates, tt.names, v)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("expandImages = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPlanReleaseRefusesMovedTag(t *testing.T) {
	ctx := context.Background()
	dir := productRepo(t)
	archive := inventory.NewArchive(t.TempDir())
	if err := archive.SaveRelease(inventory.ReleaseRecord{Product: "app", Release: "v2", Commit: strings.Repeat("a", 40), Scanned: time.Now()}); err != nil {
		t.Fatal(err)
	}
	env := &Env{Config: &config.Config{}, Archive: archive, Cwd: dir}
	if _, err := planRelease(ctx, env, "", "v2", func(string) {}); err == nil || !strings.Contains(err.Error(), "the tag now points to") {
		t.Fatalf("error %v, want a moved tag", err)
	}
}

func ptr(s string) *string { return &s }
