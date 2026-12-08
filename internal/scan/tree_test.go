package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// appRepo makes a repository like the ones scanned in practice: a nested
// .gitignore, ignored build output, and a Claude Code worktree inside it.
func appRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(dir, ".gitignore"), "dist/\n")
	writeFile(t, filepath.Join(dir, "requirements.txt"), "requests==2.32.4\n")
	writeFile(t, filepath.Join(dir, "web", ".gitignore"), "node_modules/\n")
	writeFile(t, filepath.Join(dir, "web", "package-lock.json"), "{}\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "first")
	git(t, dir, "worktree", "add", "-q", "-b", "x", filepath.Join(dir, ".claude", "worktrees", "x"))
	writeFile(t, filepath.Join(dir, "web", "node_modules", "a", "package.json"), "{}\n")
	writeFile(t, filepath.Join(dir, "dist", "Containerfile"), "FROM scratch\n")
	writeFile(t, filepath.Join(dir, "new", "Containerfile"), "FROM scratch\n")
}

func TestListTree(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		setup    func(t *testing.T, root string) string // returns the directory to scan
		files    []string
		excludes []string
		absent   []string
	}{
		{
			name: "repository",
			setup: func(t *testing.T, root string) string {
				appRepo(t, root)
				return root
			},
			files:    []string{"requirements.txt", "web/package-lock.json", "new/Containerfile"},
			excludes: []string{"./.git", "./dist", "./web/node_modules", "./.claude/worktrees/x"},
			absent:   []string{"web/node_modules/a/package.json", "dist/Containerfile", ".claude/worktrees/x/requirements.txt"},
		},
		{
			name: "folder of repositories",
			setup: func(t *testing.T, root string) string {
				appRepo(t, filepath.Join(root, "app"))
				writeFile(t, filepath.Join(root, "loose", "requirements.txt"), "flask==3.0.0\n")
				return root
			},
			files:    []string{"app/requirements.txt", "app/web/package-lock.json", "app/new/Containerfile", "loose/requirements.txt"},
			excludes: []string{"**/node_modules", "./app/.git", "./app/dist", "./app/web/node_modules", "./app/.claude/worktrees/x"},
			absent:   []string{"app/web/node_modules/a/package.json", "app/dist/Containerfile", "app/.claude/worktrees/x/requirements.txt"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if resolved, err := filepath.EvalSymlinks(root); err == nil {
				root = resolved
			}
			tr, err := listTree(ctx, c.setup(t, root))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range c.files {
				if !slices.Contains(tr.files, f) {
					t.Errorf("files lack %s: %v", f, tr.files)
				}
			}
			for _, f := range c.absent {
				if slices.Contains(tr.files, f) {
					t.Errorf("files include %s", f)
				}
			}
			for _, e := range c.excludes {
				if !slices.Contains(tr.exclude, e) {
					t.Errorf("excludes lack %s: %v", e, tr.exclude)
				}
			}
		})
	}
}
