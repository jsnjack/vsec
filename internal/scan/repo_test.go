package scan

import (
	"context"
	"io"
	"os"
	"syscall"
	"testing"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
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
