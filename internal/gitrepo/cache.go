package gitrepo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// vsec keeps its own clone of every repository it scans at a ref, never a
// user's clone: <cache>/git/<host>/<path>.git, bare and shallow, holding only
// the commits asked for. Every vsec process shares it, as gdiff's processes
// share their cache clones. A fetch locks the clone (<clone>.lock) for its few
// seconds; reading a commit takes the lock shared, so a scan reads while
// another waits to fetch, and each scan exports its files into its own
// directory with Archive.

// CloneMaxAge is how long a cache clone that no scan used is kept.
const CloneMaxAge = 14 * 24 * time.Hour

// Ref kinds FetchRef reports.
const (
	RefTag    = "tag"
	RefBranch = "branch"
	RefCommit = "commit"
)

// CloneDir is the cache clone of the repository at key, a remote reduced to
// host/path (config.NormalizeRemote).
func CloneDir(cacheDir, key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		switch {
		case p == "" || p == "." || p == "..":
			parts[i] = "_"
		case i < len(parts)-1 && (strings.HasSuffix(p, ".git") || strings.HasSuffix(p, ".git.lock")):
			// host/shop.git/x would be inside the clone of host/shop, and
			// host/shop.git.lock/x would take the place of its lock file.
			parts[i] = p + "_"
		}
	}
	return filepath.Join(cacheDir, "git", filepath.Join(parts...)+".git")
}

// FetchRef makes the cache clone dir hold ref of the repository at url and
// returns its commit and kind. A tag is looked up before a branch of the same
// name. A tag or full commit the clone holds is not fetched again, because
// neither moves; a branch is fetched on every call. Only the commit is
// fetched, without history, and git never asks for a password.
func FetchRef(ctx context.Context, dir, url, ref string) (commit, kind string, err error) {
	return fetchRef(ctx, dir, url, ref)
}

// fetchRef is FetchRef with more environment variables for git fetch.
func fetchRef(ctx context.Context, dir, url, ref string, env ...string) (commit, kind string, err error) {
	if strings.HasPrefix(url, "-") {
		return "", "", fmt.Errorf("%s: %w", url, ErrOptionAddress)
	}
	if err := checkRef(ctx, ref); err != nil {
		return "", "", err
	}
	unlock, err := lock(dir, syscall.LOCK_EX)
	if err != nil {
		return "", "", err
	}
	defer unlock()
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", "", fmt.Errorf("create cache clone: %w", err)
		}
		if _, err := run(ctx, dir, "init", "--bare", "--quiet"); err != nil {
			return "", "", err
		}
	}
	if err := exportEverything(dir); err != nil {
		return "", "", err
	}
	if fullCommit.MatchString(ref) {
		if c, _ := revParse(ctx, dir, ref+"^{commit}"); c != "" {
			return c, RefCommit, nil
		}
		if err := fetch(ctx, dir, url, ref+":refs/vsec/commits/"+ref, env...); err != nil {
			if missingRef(err) {
				return "", "", fmt.Errorf("%s has %w %s", url, ErrNoCommit, ref)
			}
			return "", "", err
		}
		c, err := revParse(ctx, dir, ref+"^{commit}")
		return c, RefCommit, err
	}
	if c, _ := revParse(ctx, dir, "refs/tags/"+ref+"^{commit}"); c != "" {
		return c, RefTag, nil
	}
	err = fetch(ctx, dir, url, "+refs/tags/"+ref+":refs/tags/"+ref, env...)
	if err == nil {
		c, err := revParse(ctx, dir, "refs/tags/"+ref+"^{commit}")
		return c, RefTag, err
	}
	if !missingRef(err) {
		return "", "", err
	}
	branch := "refs/vsec/branches/" + ref
	if err := fetch(ctx, dir, url, "+refs/heads/"+ref+":"+branch, env...); err != nil {
		if !missingRef(err) {
			return "", "", err
		}
		if shortCommit.MatchString(ref) {
			return "", "", fmt.Errorf("%s is no tag or branch of %s; %w", ref, url, ErrShortCommit)
		}
		return "", "", fmt.Errorf("%s has no tag or branch %s", url, ref)
	}
	c, err := revParse(ctx, dir, branch+"^{commit}")
	return c, RefBranch, err
}

// ErrNoCommit marks a commit the remote does not have.
var ErrNoCommit = errors.New("no commit")

// Errors of the targets FetchRef refuses before git runs.
var (
	ErrOptionAddress = errors.New("a repository address cannot start with -")
	ErrInvalidRef    = errors.New("no valid tag, branch or commit name")
)

// checkRef refuses a ref that is no valid git ref name. A fetch would read v*
// as a pattern and fetch every tag it matches.
func checkRef(ctx context.Context, ref string) error {
	err := exec.CommandContext(ctx, "git", "check-ref-format", "refs/tags/"+ref).Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return fmt.Errorf("%q: %w", ref, ErrInvalidRef)
	default:
		return fmt.Errorf("git check-ref-format %s: %w", ref, err)
	}
}

// exportAttributes turns off export-ignore and export-subst, with which a
// commit's .gitattributes make git archive leave out or rewrite files for
// release tarballs. An export is saved under the same key as a scan of a clean
// clone at that commit, so it must hold every file as committed.
const exportAttributes = "* -export-ignore -export-subst\n"

// exportEverything writes exportAttributes to the clone's info/attributes,
// which wins over the .gitattributes files of every commit. It runs on every
// fetch, so clones made before it existed get it too.
func exportEverything(dir string) error {
	path := filepath.Join(dir, "info", "attributes")
	if data, err := os.ReadFile(path); err == nil && string(data) == exportAttributes {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(exportAttributes), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// ReadLock takes the cache clone dir's lock shared, for reading a commit
// while no fetch changes the clone. Call the returned function to release it.
func ReadLock(dir string) (func(), error) { return lock(dir, syscall.LOCK_SH) }

// lock takes the lock file beside dir, creating it, and marks the clone as
// used now, for PruneClones.
func lock(dir string, how int) (func(), error) {
	path := dir + ".lock"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create cache directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		return nil, errors.Join(fmt.Errorf("lock %s: %w", path, err), f.Close())
	}
	now := time.Now()
	if err := os.Chtimes(path, now, now); err != nil {
		traceErr("mark cache clone used", err)
	}
	return func() {
		if err := errors.Join(syscall.Flock(int(f.Fd()), syscall.LOCK_UN), f.Close()); err != nil {
			traceErr("unlock cache clone", err)
		}
	}, nil
}

// PruneClones deletes the cache clones under cacheDir/git that no scan used
// for maxAge, skipping any a process holds, and the per-product mirrors of
// earlier versions of vsec (<cache>/git/<product>.git). It returns what it
// deleted.
func PruneClones(cacheDir string, maxAge time.Duration) []string {
	root := filepath.Join(cacheDir, "git")
	var removed []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasSuffix(e.Name(), ".git") {
			if err := os.RemoveAll(filepath.Join(root, e.Name())); err == nil {
				removed = append(removed, filepath.Join(root, e.Name()))
			}
		}
	}
	cutoff := time.Now().Add(-maxAge)
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".git.lock") {
			if err == nil && d.IsDir() && strings.HasSuffix(path, ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || info.ModTime().After(cutoff) {
			return nil
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return nil
		}
		defer func() {
			if err := f.Close(); err != nil {
				traceErr("close cache lock", err)
			}
		}()
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return nil // a scan holds it
		}
		// The lock file stays: a process waiting for it would get a lock on the
		// removed file while the next one locks a new file at the same path.
		dir := strings.TrimSuffix(path, ".lock")
		if _, err := os.Stat(dir); err != nil {
			return nil // pruned before
		}
		if err := os.RemoveAll(dir); err != nil {
			traceErr("prune cache clone", err)
			return nil
		}
		removed = append(removed, dir)
		return nil
	})
	if walkErr != nil {
		traceErr("walk cache clones", walkErr)
	}
	return removed
}

// revParse returns the object name rev resolves to, or "" when it does not.
func revParse(ctx context.Context, dir, rev string) (string, error) {
	out, err := run(ctx, dir, "rev-parse", "--verify", "--quiet", rev)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
