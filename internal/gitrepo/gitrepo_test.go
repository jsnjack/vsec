package gitrepo

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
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
	if _, ok, err := Show(ctx, dir, commit, ".secscan.toml"); err != nil || ok {
		t.Errorf("Show(missing) = %v, %v", ok, err)
	}

	dst := t.TempDir()
	if err := Archive(ctx, dir, commit, dst); err != nil {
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

func TestFetchRelease(t *testing.T) {
	ctx := context.Background()
	remote := repo(t)
	git(t, remote, "tag", "-a", "-m", "release", "v1.0")
	first, err := Head(ctx, remote)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(remote, "later.txt"), "x\n")
	git(t, remote, "add", ".")
	git(t, remote, "commit", "-q", "-m", "second")
	second, err := Head(ctx, remote)
	if err != nil {
		t.Fatal(err)
	}
	url := "file://" + remote
	mirror := filepath.Join(t.TempDir(), "product.git")

	got, err := FetchRelease(ctx, mirror, url, "v1.0")
	if err != nil || got != first {
		t.Fatalf("FetchRelease(v1.0) = %q, %v; want %s", got, err, first)
	}
	if data, ok, err := Show(ctx, mirror, got, "requirements.txt"); err != nil || !ok || string(data) != "requests==2.19.0\n" {
		t.Fatalf("Show in the mirror = %q, %v, %v", data, ok, err)
	}
	if err := Archive(ctx, mirror, got, t.TempDir()); err != nil {
		t.Fatalf("Archive from the shallow mirror: %v", err)
	}
	got, err = FetchRelease(ctx, mirror, url, second)
	if err != nil || got != second {
		t.Fatalf("FetchRelease(full commit) = %q, %v; want %s", got, err, second)
	}
	if got, err := FetchRelease(ctx, mirror, url, "v9.9"); err != nil || got != "" {
		t.Fatalf("FetchRelease(missing tag) = %q, %v; want no commit", got, err)
	}
	if _, err := FetchRelease(ctx, mirror, url, "abcdef1"); !errors.Is(err, ErrShortCommit) {
		t.Fatalf("FetchRelease(short commit) error = %v, want ErrShortCommit", err)
	}
	// A name the mirror holds is read without the remote.
	if got, err := FetchRelease(ctx, mirror, "file:///nonexistent", "v1.0"); err != nil || got != first {
		t.Fatalf("FetchRelease(held tag, remote gone) = %q, %v", got, err)
	}
	if got, err := Commit(ctx, mirror, second[:9]); err != nil || got != second {
		t.Fatalf("Commit(short) = %q, %v; want %s", got, err, second)
	}
}
