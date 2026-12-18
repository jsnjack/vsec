package scan

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"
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

// remoteRepo makes a repository to fetch from, with a tag v1 and the given
// .vsec.toml ("" for none), and returns its file:// URL.
func remoteRepo(t *testing.T, productFile string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(dir, "requirements.txt"), "requests==2.32.4\n")
	if productFile != "" {
		writeFile(t, filepath.Join(dir, config.RepoFile), productFile)
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "first")
	git(t, dir, "tag", "v1")
	return "file://" + dir
}

// A repository at a ref is named by its .vsec.toml, else by the user config
// section with its remote, else by its last part; --as names it outright.
func TestFetchRepoSettings(t *testing.T) {
	ctx := context.Background()
	plain := remoteRepo(t, "")
	named := remoteRepo(t, "product = \"shop\"\n")
	cfg := &config.Config{Products: map[string]config.UserProduct{"configured": {Remote: plain, NotShipped: []string{"**/tests/**"}}}}
	env := &Env{Config: &config.Config{}, Display: display.New(io.Discard), CacheDir: t.TempDir()}
	repoTarget := func(url string) target.Target {
		return target.Target{Kind: target.Repo, Input: url + "@v1", Repo: url, Ref: "v1"}
	}
	cases := []struct {
		name, url, asProduct string
		cfg                  *config.Config
		want, wantErr        string
	}{
		{"the repository's last part", plain, "", &config.Config{}, filepath.Base(strings.TrimPrefix(plain, "file://")), ""},
		{"the user config by remote", plain, "", cfg, "configured", ""},
		{"its .vsec.toml", named, "", &config.Config{}, "shop", ""},
		{"--as", plain, "release-name", &config.Config{}, "release-name", ""},
		{"--as against its .vsec.toml", named, "other", &config.Config{}, "", "names product shop, not other"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env.Config = c.cfg
			r, err := fetchRepo(ctx, env, repoTarget(c.url))
			if err != nil {
				t.Fatal(err)
			}
			if r.kind != "tag" || len(r.commit) != 40 || r.what() != "tag v1 at "+r.commit[:7] {
				t.Errorf("fetched %s %s: %q", r.kind, r.commit, r.what())
			}
			p, err := r.settings(ctx, env, c.asProduct)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("settings error %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil || p.Name != c.want {
				t.Fatalf("product %q, %v; want %q", p.Name, err, c.want)
			}
		})
	}
	if _, err := fetchRepo(ctx, env, target.Target{Kind: target.Repo, Input: plain + "@abcdef1", Repo: plain, Ref: "abcdef1"}); err == nil || datasync.FixOf(err) != "give the full 40-character commit" {
		t.Errorf("short commit: %v, fix %q", err, datasync.FixOf(err))
	}
}

func TestRepoName(t *testing.T) {
	for in, want := range map[string]string{
		"github.com/acme/shop":             "shop",
		"git@github.com:acme/shop.git":     "shop",
		"https://gitlab.example.com/a/b/c": "c",
	} {
		if got := repoName(in); got != want {
			t.Errorf("repoName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The release command a working-copy scan suggests fetches from the origin's
// port, which the short host/path form cannot carry.
func TestFetchAddress(t *testing.T) {
	for in, want := range map[string]string{
		"git@github.com:acme/shop.git":                "github.com/acme/shop",
		"https://github.com/acme/shop.git":            "github.com/acme/shop",
		"ssh://git@git.example.com:2222/org/repo.git": "ssh://git@git.example.com:2222/org/repo.git",
		"https://git.example.com:8443/org/repo":       "https://git.example.com:8443/org/repo",
		// Credentials would be printed and saved with the address.
		"https://ci-token:secret@git.example.com:8443/org/repo": "https://git.example.com:8443/org/repo",
		"ssh://git:secret@git.example.com:2222/org/repo.git":    "ssh://git@git.example.com:2222/org/repo.git",
		"https://ci-token:secret@gitlab.example.com/org/repo":   "gitlab.example.com/org/repo",
	} {
		if got := fetchAddress(in); got != want {
			t.Errorf("fetchAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// A release's report uses the priority settings its scan used: those saved
// with it, or for a release saved before vsec saved them, the user config with
// the .vsec.toml at its commit on top, which applies with or without a
// product key because the scan named the product itself.
func TestReleasePolicyOf(t *testing.T) {
	ctx := context.Background()
	clone := func(productFile string) (string, string) {
		dir := t.TempDir()
		git(t, dir, "init", "-q", "-b", "main")
		writeFile(t, filepath.Join(dir, config.RepoFile), productFile)
		git(t, dir, "add", ".")
		git(t, dir, "commit", "-q", "-m", "first")
		return dir, git(t, dir, "rev-parse", "HEAD")
	}
	unnamed, unnamedCommit := clone("[priority]\nepss = 0.3\n")
	named, namedCommit := clone("product = \"shop\"\n[priority]\nepss = 0.3\n")
	other, otherCommit := clone("product = \"other\"\n[priority]\nepss = 0.3\n")
	cfg := &config.Config{}
	tests := []struct {
		name        string
		dir, commit string
		saved       *findings.Policy
		want        float64
	}{
		{"saved with the release", t.TempDir(), "aaa2dfb", &findings.Policy{EPSS: 0.5}, 0.5},
		{"a .vsec.toml without a product key", unnamed, unnamedCommit, nil, 0.3},
		{"a .vsec.toml that names the product", named, namedCommit, nil, 0.3},
		{"a clone of another product", other, otherCommit, nil, findings.DefaultEPSS},
		{"a release of images only", t.TempDir(), "", nil, findings.DefaultEPSS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &store.Release{Product: "shop", Release: "v1", Commit: tt.commit, Policy: tt.saved}
			got, err := ReleasePolicyOf(ctx, cfg, "", tt.dir, r)
			if err != nil {
				t.Fatal(err)
			}
			if got.EPSS != tt.want {
				t.Errorf("EPSS %v, want %v", got.EPSS, tt.want)
			}
		})
	}
}
