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
	writeFile(t, filepath.Join(dir, config.RepoFile), "product = \"app\"\nimages_file = \"images.txt\"\nimage_ref = \"registry.example.com/app/{image}:{commit}\"\n")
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
	v2 := git(t, dir, "rev-parse", "v2^{commit}")
	user := &config.Config{Products: map[string]config.UserProduct{
		"app": {Remote: "https://github.com/example/app", ImagesFile: ptr("images.txt"), ImageRef: ptr("registry.example.com/app/{image}:{tag}")},
	}}
	tests := []struct {
		name      string
		cfg       *config.Config
		tag       string
		wantNames []string
		wantRef   string
		wantErr   string
		wantFix   string
	}{
		{"settings at the release commit", &config.Config{}, "v2", []string{"web", "api", "worker"}, "registry.example.com/app/web:" + v2, "", ""},
		{"user config covers releases before the file", user, "v1", []string{"web", "api"}, "registry.example.com/app/web:v1", "", ""},
		{"unknown product", &config.Config{}, "v1", nil, "", "no product settings", "add product"},
		{"missing tag", &config.Config{}, "v9", nil, "", "tag v9 not found", "git fetch --tags"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := &Env{Config: tt.cfg, Archive: inventory.NewArchive(t.TempDir()), Cwd: dir}
			p, err := planRelease(ctx, env, tt.tag)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(datasync.FixOf(err), tt.wantFix) {
					t.Fatalf("error %v (fix %q), want %q with fix %q", err, datasync.FixOf(err), tt.wantErr, tt.wantFix)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(p.names, tt.wantNames) {
				t.Errorf("images %v, want %v", p.names, tt.wantNames)
			}
			ref, err := p.product.Ref(p.names[0], p.commit, p.tag)
			if err != nil || ref != tt.wantRef {
				t.Errorf("ref %q, %v; want %q", ref, err, tt.wantRef)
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
	if _, err := planRelease(ctx, env, "v2"); err == nil || !strings.Contains(err.Error(), "the tag now points to") {
		t.Fatalf("error %v, want a moved tag", err)
	}
}

func ptr(s string) *string { return &s }
