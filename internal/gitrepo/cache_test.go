package gitrepo

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
	if err := Archive(ctx, clone, commit, t.TempDir(), "."); err != nil {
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

// A commit's .gitattributes can mark files export-ignore or export-subst for
// release tarballs; the export a scan reads holds every file as committed, also
// from a clone made before vsec turned them off.
func TestArchiveKeepsExportAttributes(t *testing.T) {
	ctx := context.Background()
	remote := repo(t)
	write(t, filepath.Join(remote, ".gitattributes"), "requirements.txt export-ignore\nversion.txt export-subst\n")
	write(t, filepath.Join(remote, "version.txt"), "$Format:%H$\n")
	git(t, remote, "add", ".")
	git(t, remote, "commit", "-q", "-m", "attributes")
	git(t, remote, "tag", "v2")
	cases := []struct {
		name  string
		setup func(t *testing.T, clone string)
	}{
		{"a new clone", func(*testing.T, string) {}},
		{"a clone without info/attributes", func(t *testing.T, clone string) {
			if _, _, err := FetchRef(ctx, clone, "file://"+remote, "v2"); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(clone, "info", "attributes")); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clone := CloneDir(t.TempDir(), "example.com/org/product")
			c.setup(t, clone)
			commit, _, err := FetchRef(ctx, clone, "file://"+remote, "v2")
			if err != nil {
				t.Fatal(err)
			}
			dst := t.TempDir()
			if err := Archive(ctx, clone, commit, dst, "."); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{"requirements.txt": "requests==2.19.0\n", "version.txt": "$Format:%H$\n"} {
				if got, err := os.ReadFile(filepath.Join(dst, name)); err != nil || string(got) != want {
					t.Errorf("exported %s = %q, %v; want %q", name, got, err, want)
				}
			}
		})
	}
}

// A target reaches git as an argument: an address git would read as an option,
// or a ref it would read as a pattern, is refused before git runs, and git is
// told where its options end.
func TestFetchRefRefusesOptionsAndPatterns(t *testing.T) {
	ctx := context.Background()
	remote := repo(t)
	git(t, remote, "tag", "v2")
	marker := filepath.Join(t.TempDir(), "marker")
	inject := "--upload-pack=touch " + marker + ";x://h/p"
	cases := []struct{ name, url, ref, want string }{
		{"an option as the address", inject, "v1", "cannot start with -"},
		{"a pattern as the ref", "file://" + remote, "v*", `"v*": no valid tag, branch or commit name`},
		{"a range as the ref", "file://" + remote, "v1..v2", "no valid tag"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clone := CloneDir(t.TempDir(), "example.com/org/product")
			if _, _, err := FetchRef(ctx, clone, c.url, c.ref); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("FetchRef error = %v, want %q", err, c.want)
			}
			if _, err := os.Stat(clone); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the clone was made: %v", err)
			}
		})
	}
	t.Run("an option as the address of a fetch", func(t *testing.T) {
		clone := t.TempDir()
		git(t, clone, "init", "-q", "--bare")
		if err := fetch(ctx, clone, inject, "+refs/tags/v1:refs/tags/v1"); err == nil {
			t.Error("the fetch succeeded")
		}
	})
	if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("git ran the command in the address: %v", err)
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
	// Another process may be waiting for the lock of the clone just deleted.
	if _, err := os.Stat(unused + ".lock"); err != nil {
		t.Errorf("the lock file of a deleted clone was removed: %v", err)
	}
	if again := PruneClones(cache, CloneMaxAge); slices.Contains(again, unused) {
		t.Errorf("second prune removed %q, which the first removed", again)
	}
}
