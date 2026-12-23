package scan

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/discover"
	"github.com/jsnjack/vsec/internal/gitrepo"
)

// tree is what a scan reads in a directory: its files, and the Syft exclusions
// that keep Syft to the same files. Discovery, Syft and the vendored checks all
// read it, so they agree on what was scanned.
type tree struct {
	top     string   // top of the git work tree the directory is in; "" when git does not decide
	files   []string // regular files, relative to the directory, with forward slashes
	exclude []string // Syft exclusion patterns
}

// skipDirs are never walked outside git; defaultExcludes are the same names for
// Syft.
var (
	skipDirs        = []string{".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
	defaultExcludes = []string{"**/.git", "**/node_modules", "**/.venv", "**/venv", "**/__pycache__", "**/.tox"}
)

var globMeta = regexp.MustCompile(`[*?\[\]{}\\]`)

// listTree lists what a directory scan of dir reads.
//
// Inside a git work tree it is what git tracks or would track: git applies the
// .gitignore files of every directory, and the repositories nested in it
// (worktrees such as .claude/worktrees/x, clones, submodules) are left out. A
// directory git ignores, such as bin/, and one outside git are walked, skipping
// skipDirs; each repository found there is listed through git from its own top.
func listTree(ctx context.Context, dir string) (tree, error) {
	top, err := gitrepo.Top(ctx, dir)
	switch {
	case errors.Is(err, gitrepo.ErrNotRepository):
	case err != nil:
		return tree{}, err
	default:
		ignored := false
		if dir != top {
			if ignored, err = gitrepo.IsIgnored(ctx, dir); err != nil {
				return tree{}, err
			}
		}
		if !ignored {
			t := tree{top: top, exclude: []string{"./.git"}}
			return t, t.addRepository(ctx, dir, "")
		}
	}
	t := tree{exclude: slices.Clone(defaultExcludes)}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return nil
			}
			return err
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if slices.Contains(skipDirs, d.Name()) {
				return filepath.SkipDir
			}
			if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil {
				// A repository: its own .gitignore files decide. One git cannot
				// read, such as a worktree whose repository is gone, is walked.
				if t.addRepository(ctx, p, rel+"/") == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Type().IsRegular() {
			t.files = append(t.files, rel)
		}
		return nil
	})
	return t, err
}

// exportTree lists a commit exported with git archive: every file, since all of
// them are committed. addSubmodules adds submodules later, and excludes them.
func exportTree(dir string) (tree, error) {
	files, err := discover.Walk(dir, []string{".git"})
	return tree{files: files, exclude: []string{"./.git"}}, err
}

// addRepository adds the files git tracks or would track in repo, a directory of
// a work tree at prefix, and excludes for Syft what git ignores there and the
// repositories nested in it, whose files git does not list.
func (t *tree) addRepository(ctx context.Context, repo, prefix string) error {
	files, err := gitrepo.Files(ctx, repo)
	if err != nil {
		return err
	}
	ignored, err := gitrepo.Ignored(ctx, repo)
	if err != nil {
		return err
	}
	nested, err := gitrepo.Nested(ctx, repo)
	if err != nil {
		return err
	}
	for _, f := range files {
		// git lists deleted files and submodules too.
		if info, err := os.Stat(filepath.Join(repo, filepath.FromSlash(f))); err == nil && info.Mode().IsRegular() {
			t.files = append(t.files, prefix+f)
		}
	}
	if prefix != "" {
		ignored = append(ignored, ".git")
	}
	for _, p := range append(ignored, nested...) {
		t.exclude = append(t.exclude, excludePath(prefix+strings.TrimSuffix(p, "/")))
	}
	return nil
}

// excludePath is the Syft exclusion of one path of the scanned directory.
func excludePath(p string) string { return "./" + globMeta.ReplaceAllString(p, `\$0`) }
