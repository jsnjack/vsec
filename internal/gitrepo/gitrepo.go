// Package gitrepo runs git for scans: the repository top, ignored paths, whether
// the working tree is clean, tags, files at a commit, git archive, and the
// mirrors release scans fetch into.
package gitrepo

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// ErrNotRepository marks a directory outside any git work tree.
var ErrNotRepository = errors.New("not in a git repository")

func run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out, fmt.Errorf("git %s: %s: %w", strings.Join(args, " "), strings.TrimSpace(stderr.String()), err)
		}
		return out, fmt.Errorf("run git: %w", err)
	}
	return out, nil
}

// Top returns the top directory of the work tree that holds dir.
func Top(ctx context.Context, dir string) (string, error) {
	out, err := run(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		if strings.Contains(err.Error(), "not a git repository") {
			return "", ErrNotRepository
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// Ignored lists the paths under dir that git ignores, relative to dir, with
// ignored directories collapsed to one entry ending in "/".
func Ignored(ctx context.Context, dir string) ([]string, error) {
	out, err := run(ctx, dir, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z")
	if err != nil {
		return nil, err
	}
	return splitZ(out), nil
}

// Files lists the files under dir that git tracks or would track, relative to
// dir: what a directory scan reads.
func Files(ctx context.Context, dir string) ([]string, error) {
	out, err := run(ctx, dir, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	return splitZ(out), nil
}

// Nested lists the repositories inside dir that git does not descend into,
// relative to dir: work trees and clones that are not tracked, such as
// .claude/worktrees/x, and submodules. git lists none of their files, so none of
// the files they ignore either.
func Nested(ctx context.Context, dir string) ([]string, error) {
	others, err := run(ctx, dir, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range splitZ(others) {
		// Without --directory, git names only nested repositories by a directory.
		if d, ok := strings.CutSuffix(p, "/"); ok {
			out = append(out, d)
		}
	}
	staged, err := run(ctx, dir, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, err
	}
	for _, line := range splitZ(staged) {
		meta, p, ok := strings.Cut(line, "\t")
		if ok && strings.HasPrefix(meta, "160000 ") {
			out = append(out, p)
		}
	}
	return out, nil
}

// IsIgnored reports whether git ignores path.
func IsIgnored(ctx context.Context, path string) (bool, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", filepath.Dir(path), "check-ignore", "-q", "--", filepath.Base(path))
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return false, nil
	default:
		return false, fmt.Errorf("git check-ignore %s: %w", path, err)
	}
}

// Changes counts what `git status` shows: modified, staged and untracked files
// that are not ignored, and submodules at another commit than recorded or with
// changes of their own, also those whose ignore setting hides them.
func Changes(ctx context.Context, top string) (int, error) {
	out, err := run(ctx, top, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none")
	if err != nil {
		return 0, err
	}
	n := 0
	entries := splitZ(out)
	for i := 0; i < len(entries); i++ {
		n++
		// A rename or copy is followed by its source path.
		if len(entries[i]) > 1 && (entries[i][0] == 'R' || entries[i][0] == 'C') {
			i++
		}
	}
	return n, nil
}

// Hidden counts the tracked files whose changes `git status` does not show:
// those marked assume-unchanged or skip-worktree, which include the files a
// sparse checkout leaves out.
func Hidden(ctx context.Context, top string) (int, error) {
	out, err := run(ctx, top, "ls-files", "-v", "-z")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, entry := range splitZ(out) {
		// ls-files -v tags skip-worktree files S, and assume-unchanged ones in lower case.
		if tag := entry[0]; tag == 'S' || ('a' <= tag && tag <= 'z') {
			n++
		}
	}
	return n, nil
}

// Head returns the commit HEAD points to.
func Head(ctx context.Context, top string) (string, error) {
	out, err := run(ctx, top, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// MergeBase returns the commit where HEAD of the clone at top left ref, a
// branch, tag or commit of the clone as it is: their best common ancestor, as
// git merge-base finds it. In a shallow clone that lacks their history it
// says to fetch it.
func MergeBase(ctx context.Context, top, ref string) (string, error) {
	if ref == "" || strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("%q: %w", ref, ErrInvalidRef)
	}
	if _, err := run(ctx, top, "rev-parse", "--verify", "--quiet", ref+"^{commit}"); err != nil {
		return "", fmt.Errorf("the clone at %s has no branch, tag or commit %s", top, ref)
	}
	out, err := run(ctx, top, "merge-base", ref, "HEAD")
	if err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return "", err
	}
	if out, err := run(ctx, top, "rev-parse", "--is-shallow-repository"); err == nil && strings.TrimSpace(string(out)) == "true" {
		return "", fmt.Errorf("HEAD and %s have no common commit in the shallow clone at %s: fetch their history first, such as git fetch --unshallow", ref, top)
	}
	return "", fmt.Errorf("HEAD and %s have no common commit", ref)
}

// Checkout says what is checked out in the clone at top: "tag v1.4.2" when
// HEAD is at a tag, "branch main" on a branch, or "detached HEAD".
func Checkout(ctx context.Context, top string) string {
	if out, err := run(ctx, top, "tag", "--points-at", "HEAD", "--sort=-version:refname"); err == nil {
		if tag, _, _ := strings.Cut(string(out), "\n"); strings.TrimSpace(tag) != "" {
			return "tag " + strings.TrimSpace(tag)
		}
	}
	if out, err := run(ctx, top, "symbolic-ref", "--quiet", "--short", "HEAD"); err == nil {
		return "branch " + strings.TrimSpace(string(out))
	}
	return "detached HEAD"
}

// LatestTag returns the highest version among the tags matching glob (any
// tag when glob is ""), or "" when there is none. It sorts by version, not by
// ancestry: a product that tags releases on release branches has none of
// them behind the main branch's HEAD.
func LatestTag(ctx context.Context, top, glob string) string {
	args := []string{"tag", "--list", "--sort=-version:refname"}
	if glob != "" {
		args = append(args, glob)
	}
	out, err := run(ctx, top, args...)
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimSpace(first)
}

// TagCommit returns the commit a tag points to, or "" when there is no such tag.
func TagCommit(ctx context.Context, top, tag string) (string, error) {
	out, err := run(ctx, top, "rev-parse", "--verify", "--quiet", "refs/tags/"+tag+"^{commit}")
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

var (
	fullCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	shortCommit = regexp.MustCompile(`^[0-9a-f]{7,39}$`)
)

// Commit resolves a release name in the repository at dir: a tag, or else a
// commit given by 7 to 40 hex digits. It returns "" when there is neither.
func Commit(ctx context.Context, dir, name string) (string, error) {
	commit, err := TagCommit(ctx, dir, name)
	if err != nil || commit != "" || !looksLikeCommit(name) {
		return commit, err
	}
	out, err := run(ctx, dir, "rev-parse", "--verify", "--quiet", name+"^{commit}")
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func looksLikeCommit(name string) bool {
	return fullCommit.MatchString(name) || shortCommit.MatchString(name)
}

// ErrShortCommit marks a commit abbreviation that a fetch cannot use.
var ErrShortCommit = errors.New("a commit fetched from the remote needs its full 40-character hash")

// fetch fetches one refspec without history and never prompts for a password,
// so a scan in CI fails instead of waiting. env adds environment variables.
func fetch(ctx context.Context, dir, url, refspec string, env ...string) error {
	args := []string{"-C", dir, "fetch", "--quiet", "--depth=1", "--no-tags", "--no-write-fetch-head", "--", url, refspec}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(append(os.Environ(), "GIT_TERMINAL_PROMPT=0"), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git fetch %s %s: %s: %w", url, refspec, strings.TrimSpace(stderr.String()), err)
	}
	return nil
}

// missingRef reports whether a fetch failed because the remote lacks the ref
// or commit, rather than for access or network reasons.
func missingRef(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "couldn't find remote ref") || strings.Contains(msg, "not our ref") ||
		strings.Contains(msg, "unadvertised object")
}

// Show returns a file at a commit; ok is false when the commit has no such file.
func Show(ctx context.Context, top, commit, path string) (data []byte, ok bool, err error) {
	if _, err := run(ctx, top, "cat-file", "-e", commit+":"+path); err != nil {
		return nil, false, nil
	}
	out, err := run(ctx, top, "cat-file", "blob", commit+":"+path)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// Origin returns the URL of the origin remote, or "".
func Origin(ctx context.Context, top string) string {
	out, err := run(ctx, top, "remote", "get-url", "origin")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Archive writes the files of a commit into the directory sub of dst, "." for
// dst itself, which must exist. Nothing is written outside dst: a crafted
// commit can hold a symlink and a directory of the same name, so that the
// directory's files would go where the link points.
func Archive(ctx context.Context, top, commit, dst, sub string) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf("open export directory: %w", err)
	}
	defer closeRoot(root)
	if sub = filepath.FromSlash(sub); sub != "." {
		if err := root.MkdirAll(sub, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", sub, err)
		}
		if root, err = root.OpenRoot(sub); err != nil {
			return fmt.Errorf("open %s: %w", sub, err)
		}
		defer closeRoot(root)
	}
	cmd := exec.CommandContext(ctx, "git", "-C", top, "archive", "--format=tar", commit)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("start git archive: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git archive: %w", err)
	}
	extractErr := extract(stdout, root)
	if extractErr != nil {
		if _, err := io.Copy(io.Discard, stdout); err != nil {
			extractErr = errors.Join(extractErr, err)
		}
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("git archive %s: %s: %w", commit, strings.TrimSpace(stderr.String()), errors.Join(err, extractErr))
	}
	return extractErr
}

func closeRoot(root *os.Root) {
	if err := root.Close(); err != nil {
		traceErr("close export directory", err)
	}
}

// extract unpacks a tar stream into root, which refuses entries that leave it,
// also through a symlink.
func extract(r io.Reader, root *os.Root) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		switch h.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeSymlink:
		default:
			continue
		}
		dir := filepath.Dir(name)
		if h.Typeflag == tar.TypeDir {
			dir = name
		}
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
		switch h.Typeflag {
		case tar.TypeReg:
			if err := writeEntry(root, name, tr, h.FileInfo().Mode().Perm()); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := root.Symlink(h.Linkname, name); err != nil {
				return fmt.Errorf("create link %s: %w", name, err)
			}
		}
	}
}

func writeEntry(root *os.Root, name string, r io.Reader, perm os.FileMode) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm|0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	if _, err := io.Copy(f, r); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", name, err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

func splitZ(out []byte) []string {
	var parts []string
	for _, p := range bytes.Split(out, []byte{0}) {
		if len(p) > 0 {
			parts = append(parts, string(p))
		}
	}
	return parts
}
