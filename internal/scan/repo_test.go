package scan

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/gitrepo"
	"github.com/jsnjack/vsec/internal/target"
)

// A repository address git would read as an option, or a ref it would read as
// a pattern, fails with a fix that names the form to give, never with a git
// command to run on it.
func TestFetchRepoRefusesArguments(t *testing.T) {
	ctx := context.Background()
	url := remoteRepo(t, "")
	env := &Env{Config: &config.Config{}, Display: display.New(io.Discard), CacheDir: t.TempDir()}
	cases := []struct{ name, repo, ref, fix string }{
		{"an option as the address", "--upload-pack=touch /nonexistent;x://h/p", "v1", "give the repository as host/path, an SSH address or a URL"},
		{"a pattern as the ref", url, "v*", "give one tag, branch or full commit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := fetchRepo(ctx, env, target.Target{Kind: target.Repo, Input: c.repo + "@" + c.ref, Repo: c.repo, Ref: c.ref})
			if err == nil || datasync.FixOf(err) != c.fix {
				t.Errorf("fetchRepo error %v, fix %q; want the fix %q", err, datasync.FixOf(err), c.fix)
			}
		})
	}
}

// The cache clone's lock is held only while vsec reads from the clone, so a
// fetch of the same repository by another process never waits for a whole
// scan.
func TestFetchRepoLocksOnlyReads(t *testing.T) {
	ctx := context.Background()
	env := &Env{Config: &config.Config{}, Display: display.New(io.Discard), CacheDir: t.TempDir()}
	url := remoteRepo(t, "")
	r, err := fetchRepo(ctx, env, target.Target{Kind: target.Repo, Input: url + "@v1", Repo: url, Ref: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	locked := func() bool {
		f, err := os.OpenFile(r.dir+".lock", os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				t.Error(err)
			}
		}()
		return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil
	}
	if locked() {
		t.Error("the clone is locked after the fetch")
	}
	if _, err := r.settings(ctx, env, ""); err != nil {
		t.Fatal(err)
	}
	if locked() {
		t.Error("the clone is locked after its settings were read")
	}
	if err := r.read(func() error {
		if !locked() {
			t.Error("the clone is not locked while it is read")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The merge base of vsec diff --base is named by the clone's origin, as
// REPO@COMMIT, so it is saved as that repository's commit, and fetched from
// the clone, which holds it: an origin that needs a login the cache clone
// lacks, as in a CI checkout, or no network, does not stop it.
func TestMergeBase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(dir, "requirements.txt"), "requests==2.32.4\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "first")
	forked := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "checkout", "-q", "-b", "feature")
	writeFile(t, filepath.Join(dir, "requirements.txt"), "requests==2.19.0\n")
	git(t, dir, "commit", "-q", "-am", "downgrade")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "main moved on")
	git(t, dir, "checkout", "-q", "feature")
	writeFile(t, filepath.Join(dir, "sub", "keep"), "")

	if _, err := MergeBase(ctx, dir, "main"); err == nil || datasync.FixOf(err) != "name A: vsec diff REPO@"+forked+" "+tildePath(dir) {
		t.Errorf("MergeBase without an origin: %v, fix %q", err, datasync.FixOf(err))
	}
	git(t, dir, "remote", "add", "origin", "git@unreachable.invalid:acme/shop.git")
	got, err := MergeBase(ctx, filepath.Join(dir, "sub"), "main")
	if err != nil {
		t.Fatal(err)
	}
	want := target.Target{Kind: target.Repo, Input: "unreachable.invalid/acme/shop@" + forked, Repo: "unreachable.invalid/acme/shop", Ref: forked, From: dir}
	if got != want {
		t.Errorf("MergeBase = %+v, want %+v", got, want)
	}
	env := &Env{Config: &config.Config{}, Display: display.New(io.Discard), CacheDir: t.TempDir()}
	r, err := fetchRepo(ctx, env, got)
	if err != nil {
		t.Fatalf("fetchRepo of the merge base: %v", err)
	}
	if r.commit != forked || r.dir != gitrepo.CloneDir(env.CacheDir, "unreachable.invalid/acme/shop") {
		t.Errorf("fetched %s into %s, want %s into the origin's cache clone", r.commit, r.dir, forked)
	}
	if _, err := MergeBase(ctx, dir, "nope"); err == nil {
		t.Error("MergeBase of a ref the clone lacks: no error")
	}
}
