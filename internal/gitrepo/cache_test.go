package gitrepo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFetchRef(t *testing.T) {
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
	clone := CloneDir(t.TempDir(), "example.com/org/product")

	commit, kind, err := FetchRef(ctx, clone, url, "v1.0")
	if err != nil || commit != first || kind != RefTag {
		t.Fatalf("FetchRef(v1.0) = %q, %q, %v; want the tag at %s", commit, kind, err, first)
	}
	if data, ok, err := Show(ctx, clone, commit, "requirements.txt"); err != nil || !ok || string(data) != "requests==2.19.0\n" {
		t.Fatalf("Show in the clone = %q, %v, %v", data, ok, err)
	}
	if err := Archive(ctx, clone, commit, t.TempDir()); err != nil {
		t.Fatalf("Archive from the shallow clone: %v", err)
	}
	if commit, kind, err = FetchRef(ctx, clone, url, "main"); err != nil || commit != second || kind != RefBranch {
		t.Fatalf("FetchRef(main) = %q, %q, %v; want the branch at %s", commit, kind, err, second)
	}
	// A branch moves, so it is fetched again.
	git(t, remote, "commit", "-q", "--allow-empty", "-m", "third")
	third, err := Head(ctx, remote)
	if err != nil {
		t.Fatal(err)
	}
	if commit, _, err = FetchRef(ctx, clone, url, "main"); err != nil || commit != third {
		t.Fatalf("FetchRef(main) after a push = %q, %v; want %s", commit, err, third)
	}
	if commit, kind, err = FetchRef(ctx, clone, url, second); err != nil || commit != second || kind != RefCommit {
		t.Fatalf("FetchRef(full commit) = %q, %q, %v; want %s", commit, kind, err, second)
	}
	if _, _, err := FetchRef(ctx, clone, url, "v9.9"); err == nil || !strings.Contains(err.Error(), "has no tag or branch v9.9") {
		t.Fatalf("FetchRef(missing) error = %v", err)
	}
	if _, _, err := FetchRef(ctx, clone, url, "abcdef1"); !errors.Is(err, ErrShortCommit) {
		t.Fatalf("FetchRef(short commit) error = %v, want ErrShortCommit", err)
	}
	// A tag the clone holds is read without the remote.
	if commit, _, err := FetchRef(ctx, clone, "file:///nonexistent", "v1.0"); err != nil || commit != first {
		t.Fatalf("FetchRef(held tag, remote gone) = %q, %v", commit, err)
	}
}

// Several vsec processes fetch into one clone at once; the lock makes them
// take turns instead of failing on git's own lock files.
func TestFetchRefParallel(t *testing.T) {
	ctx := context.Background()
	remote := repo(t)
	for _, tag := range []string{"v2", "v3", "v4", "v5"} {
		git(t, remote, "commit", "-q", "--allow-empty", "-m", tag)
		git(t, remote, "tag", tag)
	}
	clone := CloneDir(t.TempDir(), "example.com/org/product")
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, errs[i] = FetchRef(ctx, clone, "file://"+remote, []string{"v1", "v2", "v3", "v4", "v5", "main", "v2", "v1"}[i])
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

func TestPruneClones(t *testing.T) {
	ctx := context.Background()
	cache := t.TempDir()
	remote := repo(t)
	used := CloneDir(cache, "example.com/org/used")
	unused := CloneDir(cache, "example.com/org/unused")
	held := CloneDir(cache, "example.com/org/held")
	for _, dir := range []string{used, unused, held} {
		if _, _, err := FetchRef(ctx, dir, "file://"+remote, "v1"); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-CloneMaxAge - time.Hour)
	for _, dir := range []string{unused, held} {
		if err := os.Chtimes(dir+".lock", old, old); err != nil {
			t.Fatal(err)
		}
	}
	mirror := filepath.Join(cache, "git", "product.git") // an earlier vsec's mirror
	write(t, filepath.Join(mirror, "HEAD"), "ref: refs/heads/main\n")

	release, err := ReadLock(held)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(held+".lock", old, old); err != nil { // ReadLock marked it used
		t.Fatal(err)
	}
	removed := PruneClones(cache, CloneMaxAge)
	release()
	if len(removed) != 2 {
		t.Errorf("removed %q, want the old mirror and the unused clone", removed)
	}
	for dir, want := range map[string]bool{used: true, unused: false, held: true, mirror: false} {
		if _, err := os.Stat(dir); (err == nil) != want {
			t.Errorf("%s exists = %v, want %v", dir, err == nil, want)
		}
	}
}
