// Package gitrepo runs git for scans: the repository top, ignored paths, whether
// the working tree is clean, tags, files at a commit, and git archive.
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
	cmd := exec.CommandContext(ctx, "git", "-C", filepath.Dir(path), "check-ignore", "-q", filepath.Base(path))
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
// that are not ignored.
func Changes(ctx context.Context, top string) (int, error) {
	out, err := run(ctx, top, "status", "--porcelain=v1", "-z", "--untracked-files=all")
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

// Head returns the commit HEAD points to.
func Head(ctx context.Context, top string) (string, error) {
	out, err := run(ctx, top, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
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

// Archive writes the files of a commit into dst, which must exist.
func Archive(ctx context.Context, top, commit, dst string) error {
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
	extractErr := extract(stdout, dst)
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

// extract unpacks a tar stream into dst, refusing entries that leave dst.
func extract(r io.Reader, dst string) error {
	tr := tar.NewReader(r)
	root, err := filepath.Abs(dst)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", dst, err)
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		target := filepath.Join(root, filepath.FromSlash(h.Name))
		if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
			return fmt.Errorf("archive entry %q leaves the target directory", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("create %s: %w", target, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("create %s: %w", filepath.Dir(target), err)
			}
			if err := writeEntry(target, tr, h.FileInfo().Mode().Perm()); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("create %s: %w", filepath.Dir(target), err)
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return fmt.Errorf("create link %s: %w", target, err)
			}
		}
	}
}

func writeEntry(target string, r io.Reader, perm os.FileMode) error {
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm|0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", target, err)
	}
	if _, err := io.Copy(f, r); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", target, err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", target, err)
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
