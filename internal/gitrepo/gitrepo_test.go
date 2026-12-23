package gitrepo

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func repo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, filepath.Join(dir, ".gitignore"), "node_modules/\n*.log\n")
	write(t, filepath.Join(dir, "requirements.txt"), "requests==2.19.0\n")
	write(t, filepath.Join(dir, "sub", "package-lock.json"), "{}\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "first")
	git(t, dir, "tag", "v1")
	return dir
}

func TestNested(t *testing.T) {
	ctx := context.Background()
	dir := repo(t)
	// A worktree inside the repository, as Claude Code makes them, with files
	// its own branch ignores.
	git(t, dir, "worktree", "add", "-q", "-b", "x", filepath.Join(dir, ".claude", "worktrees", "x"))
	write(t, filepath.Join(dir, ".claude", "worktrees", "x", "node_modules", "a", "package.json"), "{}\n")
	// A clone or scratch repository.
	git(t, dir, "init", "-q", filepath.Join(dir, "vendor", "lib"))
	write(t, filepath.Join(dir, "vendor", "lib", "go.mod"), "module lib\n")
	// A submodule: a gitlink in the index.
	head, err := Head(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+head+",mods/lib")
	// An untracked directory that is not a repository is not nested.
	write(t, filepath.Join(dir, "new", "requirements.txt"), "x==1\n")

	got, err := Nested(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if want := []string{".claude/worktrees/x", "mods/lib", "vendor/lib"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Nested = %v, want %v", got, want)
	}
}

func TestRepository(t *testing.T) {
	ctx := context.Background()
	dir := repo(t)
	write(t, filepath.Join(dir, "node_modules", "x", "package.json"), "{}\n")
	write(t, filepath.Join(dir, "build.log"), "x\n")

	top, err := Top(ctx, filepath.Join(dir, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	if resolved, _ := filepath.EvalSymlinks(dir); top != resolved && top != dir {
		t.Errorf("Top = %s, want %s", top, dir)
	}
	if _, err := Top(ctx, t.TempDir()); !errors.Is(err, ErrNotRepository) {
		t.Errorf("Top outside git = %v, want ErrNotRepository", err)
	}

	ignored, err := Ignored(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(ignored)
	if want := []string{"build.log", "node_modules/"}; !reflect.DeepEqual(ignored, want) {
		t.Errorf("Ignored = %v, want %v", ignored, want)
	}
	for _, c := range []struct {
		path string
		want bool
	}{{filepath.Join(dir, "node_modules"), true}, {filepath.Join(dir, "sub"), false}} {
		got, err := IsIgnored(ctx, c.path)
		if err != nil || got != c.want {
			t.Errorf("IsIgnored(%s) = %v, %v; want %v", c.path, got, err, c.want)
		}
	}

	n, err := Changes(ctx, dir)
	if err != nil || n != 0 {
		t.Errorf("Changes on clean tree = %d, %v", n, err)
	}
	write(t, filepath.Join(dir, "requirements.txt"), "requests==2.32.0\n")
	write(t, filepath.Join(dir, "new.txt"), "x\n")
	if n, err := Changes(ctx, dir); err != nil || n != 2 {
		t.Errorf("Changes = %d, %v; want 2", n, err)
	}

	commit, err := TagCommit(ctx, dir, "v1")
	if err != nil || len(commit) != 40 {
		t.Fatalf("TagCommit = %q, %v", commit, err)
	}
	if c, err := TagCommit(ctx, dir, "v2"); err != nil || c != "" {
		t.Errorf("TagCommit(missing) = %q, %v", c, err)
	}
	data, ok, err := Show(ctx, dir, commit, "requirements.txt")
	if err != nil || !ok || string(data) != "requests==2.19.0\n" {
		t.Errorf("Show = %q, %v, %v", data, ok, err)
	}
	if _, ok, err := Show(ctx, dir, commit, ".vsec.toml"); err != nil || ok {
		t.Errorf("Show(missing) = %v, %v", ok, err)
	}

	dst := t.TempDir()
	if err := Archive(ctx, dir, commit, dst, "."); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "sub", "package-lock.json"))
	if err != nil || string(got) != "{}\n" {
		t.Errorf("archived file = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dst, "node_modules")); !os.IsNotExist(err) {
		t.Errorf("archive contains an ignored directory: %v", err)
	}
	if o := Origin(ctx, dir); o != "" {
		t.Errorf("Origin = %q, want none", o)
	}
}

// git status shows no change to a file marked skip-worktree or
// assume-unchanged, nor the files a sparse checkout leaves out; Hidden counts
// them, so such a tree is not taken for its commit.
func TestHidden(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  int
	}{
		{"clean", func(*testing.T, string) {}, 0},
		{"an edited skip-worktree file", func(t *testing.T, dir string) {
			git(t, dir, "update-index", "--skip-worktree", "requirements.txt")
			write(t, filepath.Join(dir, "requirements.txt"), "requests==2.0.0\n")
		}, 1},
		{"an edited assume-unchanged file", func(t *testing.T, dir string) {
			git(t, dir, "update-index", "--assume-unchanged", "requirements.txt")
			write(t, filepath.Join(dir, "requirements.txt"), "requests==2.0.0\n")
		}, 1},
		{"a sparse checkout", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "other", "go.mod"), "module other\n")
			git(t, dir, "add", ".")
			git(t, dir, "commit", "-q", "-m", "other")
			git(t, dir, "sparse-checkout", "set", "sub")
		}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := repo(t)
			c.setup(t, dir)
			if n, err := Changes(ctx, dir); err != nil || n != 0 {
				t.Fatalf("Changes = %d, %v; want none shown", n, err)
			}
			if got, err := Hidden(ctx, dir); err != nil || got != c.want {
				t.Errorf("Hidden = %d, %v; want %d", got, err, c.want)
			}
		})
	}
}

// A directory whose name starts with - is a path to git, not an option.
func TestIsIgnoredDashName(t *testing.T) {
	ctx := context.Background()
	dir := repo(t)
	write(t, filepath.Join(dir, ".git", "info", "exclude"), "-build/\n")
	for _, c := range []struct {
		name string
		want bool
	}{{"-build", true}, {"-src", false}} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(dir, c.name)
			write(t, filepath.Join(path, "x.txt"), "x\n")
			if got, err := IsIgnored(ctx, path); err != nil || got != c.want {
				t.Errorf("IsIgnored(%s) = %v, %v; want %v", c.name, got, err, c.want)
			}
		})
	}
}

// The hint after a scan of a clone names the newest release by version, also
// when it was tagged on a release branch that HEAD does not descend from.
func TestLatestTag(t *testing.T) {
	ctx := context.Background()
	dir := repo(t)
	git(t, dir, "checkout", "-q", "-b", "release")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "release fix")
	git(t, dir, "tag", "v10")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "later work")
	git(t, dir, "tag", "v9")
	git(t, dir, "tag", "nightly")
	if got := LatestTag(ctx, dir, "v*"); got != "v10" {
		t.Errorf("LatestTag(v*) = %q, want v10", got)
	}
	if got := LatestTag(ctx, dir, "release-*"); got != "" {
		t.Errorf("LatestTag(release-*) = %q, want none", got)
	}
}

// vsec diff --base compares a branch with the commit where it left the base,
// not with the base's tip: work merged into main after the branch was cut is
// not the branch's. A ref the clone lacks, an option and unrelated histories
// are refused.
func TestMergeBase(t *testing.T) {
	ctx := context.Background()
	dir := repo(t)
	forked := rev(t, dir, "HEAD")
	git(t, dir, "checkout", "-q", "-b", "feature")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "feature work")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "main moved on")
	git(t, dir, "checkout", "-q", "feature")
	if got, err := MergeBase(ctx, dir, "main"); err != nil || got != forked {
		t.Errorf("MergeBase(main) = %q, %v; want %s", got, err, forked)
	}
	git(t, dir, "merge", "-q", "--no-edit", "main")
	if got, err := MergeBase(ctx, dir, "main"); err != nil || got != rev(t, dir, "main") {
		t.Errorf("MergeBase(main) after merging main = %q, %v; want main's tip", got, err)
	}
	if got, err := MergeBase(ctx, dir, "HEAD"); err != nil || got != rev(t, dir, "HEAD") {
		t.Errorf("MergeBase(HEAD) = %q, %v; want HEAD", got, err)
	}
	for _, ref := range []string{"nope", "-h", ""} {
		if got, err := MergeBase(ctx, dir, ref); err == nil {
			t.Errorf("MergeBase(%q) = %q, want an error", ref, got)
		}
	}
	git(t, dir, "checkout", "-q", "--orphan", "other")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "unrelated")
	if _, err := MergeBase(ctx, dir, "main"); err == nil || !strings.Contains(err.Error(), "no common commit") {
		t.Errorf("MergeBase(main) of unrelated histories = %v, want no common commit", err)
	}
}

func rev(t *testing.T, dir, name string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", dir, "rev-parse", name).Output()
	if err != nil {
		t.Fatalf("git rev-parse %s: %v", name, err)
	}
	return strings.TrimSpace(string(out))
}
