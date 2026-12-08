// Package discover finds the dependency, lock and container files of a source
// tree and reads what Syft does not: which manifests a lockfile pins, which
// requirements have no pinned version, and which base images Containerfiles and
// compose files pull.
package discover

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jsnjack/secscan/internal/inventory"
)

// Ecosystems of the files found, named as the packages Syft reads from them.
// Containerfiles and compose files are "container".
const (
	Python    = inventory.Python
	NPM       = inventory.NPM
	Go        = inventory.Go
	Rust      = inventory.Rust
	Ruby      = inventory.Ruby
	PHP       = inventory.PHP
	Java      = inventory.Java
	DotNet    = inventory.DotNet
	Dart      = inventory.Dart
	Swift     = inventory.Swift
	Elixir    = inventory.Elixir
	Container = "container"
)

// File is one dependency, lock or container file.
type File struct {
	Path      string   // relative to the scanned directory, with forward slashes
	Ecosystem string   // one of the constants above
	Lockfile  bool     // a file with pinned versions that Syft reads
	CoveredBy string   // the lockfile that pins this manifest, relative like Path
	Declared  int      // dependencies a manifest declares; -1 when not read
	Unpinned  []string // requirements without a pinned version, in file order
	Images    []Image  // base images of a Containerfile or compose file
}

// Image is an image reference a Containerfile or compose file uses.
type Image struct {
	Ref  string // as written, with build arguments resolved
	Skip string // why it is not pulled; empty when it is
}

// Skip reasons.
const (
	SkipLocal      = "built locally"
	SkipUnresolved = "unresolved variable"
)

// kind describes a file name secscan knows.
type kind struct {
	ecosystem string
	lockfile  bool
	// covers lists the lockfile names that pin this manifest, searched in its
	// directory and then its parents, as workspaces keep one lockfile at the top.
	covers []string
	// sameDir limits the search for covers to the manifest's directory.
	sameDir bool
}

var kinds = map[string]kind{
	"uv.lock":             {ecosystem: Python, lockfile: true},
	"poetry.lock":         {ecosystem: Python, lockfile: true},
	"pdm.lock":            {ecosystem: Python, lockfile: true},
	"pipfile.lock":        {ecosystem: Python, lockfile: true},
	"pylock.toml":         {ecosystem: Python, lockfile: true},
	"pyproject.toml":      {ecosystem: Python, covers: []string{"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"}},
	"pipfile":             {ecosystem: Python, covers: []string{"Pipfile.lock"}, sameDir: true},
	"setup.py":            {ecosystem: Python},
	"setup.cfg":           {ecosystem: Python},
	"package-lock.json":   {ecosystem: NPM, lockfile: true},
	"npm-shrinkwrap.json": {ecosystem: NPM, lockfile: true},
	"yarn.lock":           {ecosystem: NPM, lockfile: true},
	"pnpm-lock.yaml":      {ecosystem: NPM, lockfile: true},
	"bun.lock":            {ecosystem: NPM, lockfile: true},
	"package.json":        {ecosystem: NPM, covers: []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}},
	"go.mod":              {ecosystem: Go, lockfile: true},
	"go.sum":              {ecosystem: Go, covers: []string{"go.mod"}, sameDir: true},
	"go.work":             {ecosystem: Go},
	"go.work.sum":         {ecosystem: Go, covers: []string{"go.work"}, sameDir: true},
	"cargo.lock":          {ecosystem: Rust, lockfile: true},
	"cargo.toml":          {ecosystem: Rust, covers: []string{"Cargo.lock"}},
	"gemfile.lock":        {ecosystem: Ruby, lockfile: true},
	"gemfile":             {ecosystem: Ruby, covers: []string{"Gemfile.lock"}, sameDir: true},
	"composer.lock":       {ecosystem: PHP, lockfile: true},
	"composer.json":       {ecosystem: PHP, covers: []string{"composer.lock"}, sameDir: true},
	"pom.xml":             {ecosystem: Java, lockfile: true},
	"gradle.lockfile":     {ecosystem: Java, lockfile: true},
	"build.gradle":        {ecosystem: Java, covers: []string{"gradle.lockfile"}},
	"build.gradle.kts":    {ecosystem: Java, covers: []string{"gradle.lockfile"}},
	"packages.lock.json":  {ecosystem: DotNet, lockfile: true},
	"pubspec.lock":        {ecosystem: Dart, lockfile: true},
	"pubspec.yaml":        {ecosystem: Dart, covers: []string{"pubspec.lock"}, sameDir: true},
	"package.resolved":    {ecosystem: Swift, lockfile: true},
	"mix.lock":            {ecosystem: Elixir, lockfile: true},
	"mix.exs":             {ecosystem: Elixir, covers: []string{"mix.lock"}, sameDir: true},
}

// IsContainerfile reports whether name is a Containerfile or Dockerfile:
// Containerfile, Dockerfile, Containerfile.prod, api.dockerfile and the like.
func IsContainerfile(name string) bool {
	n := strings.ToLower(name)
	return n == "containerfile" || n == "dockerfile" ||
		strings.HasPrefix(n, "containerfile.") || strings.HasPrefix(n, "dockerfile.") ||
		strings.HasSuffix(n, ".containerfile") || strings.HasSuffix(n, ".dockerfile")
}

// isCompose reports whether name is a compose file.
func isCompose(name string) bool {
	n := strings.ToLower(name)
	if !strings.HasSuffix(n, ".yml") && !strings.HasSuffix(n, ".yaml") {
		return false
	}
	base := strings.TrimSuffix(strings.TrimSuffix(n, ".yml"), ".yaml")
	return base == "compose" || base == "docker-compose" || strings.HasPrefix(base, "compose.") ||
		strings.HasPrefix(base, "docker-compose.") || strings.HasPrefix(base, "docker-compose-")
}

// isRequirements reports whether name is a pip requirements file:
// requirements.txt, requirements_test.txt, main_requirements.txt, constraints.txt.
func isRequirements(name string) (lockfile, ok bool) {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "requirements") && strings.HasSuffix(n, ".txt"):
		return true, true
	case strings.Contains(n, "requirements") && strings.HasSuffix(n, ".in"),
		strings.HasPrefix(n, "constraints") && strings.HasSuffix(n, ".txt"):
		return false, true
	}
	return false, false
}

// Find reads the files in paths, relative to root, that secscan knows, sorted by
// path.
func Find(root string, paths []string) []File {
	have := map[string]string{} // lower-case path → path as found
	for _, p := range paths {
		have[strings.ToLower(p)] = p
	}
	read := func(p string) []byte {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			return nil
		}
		return data
	}
	var out []File
	for _, p := range paths {
		name := path.Base(p)
		f := File{Path: p, Declared: -1}
		switch {
		case IsContainerfile(name):
			f.Ecosystem = Container
			f.Images = containerfileImages(read(p))
		case isCompose(name):
			f.Ecosystem = Container
			f.Images = composeImages(read(p))
		default:
			if lock, ok := isRequirements(name); ok {
				f.Ecosystem, f.Lockfile = Python, lock
				pinned, unpinned := requirements(read(p))
				f.Declared, f.Unpinned = pinned+len(unpinned), unpinned
				if !lock {
					// pip-compile turns requirements.in into requirements.txt.
					if txt, ok := have[strings.ToLower(strings.TrimSuffix(p, path.Ext(p))+".txt")]; ok {
						f.CoveredBy = txt
					}
				}
				break
			}
			k, ok := kinds[strings.ToLower(name)]
			if !ok {
				continue
			}
			f.Ecosystem, f.Lockfile = k.ecosystem, k.lockfile
			f.CoveredBy = coveredBy(p, k, have)
			if f.CoveredBy == "" {
				f.Declared = declared(strings.ToLower(name), read(p))
			}
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// coveredBy returns the lockfile that pins manifest p, searching its directory
// and, unless k.sameDir, its parents.
func coveredBy(p string, k kind, have map[string]string) string {
	dir := path.Dir(p)
	for {
		for _, lock := range k.covers {
			if found, ok := have[strings.ToLower(path.Join(dir, lock))]; ok {
				return found
			}
		}
		if k.sameDir || dir == "." || dir == "/" {
			return ""
		}
		dir = path.Dir(dir)
	}
}

// Walk lists the files under root that a scan outside git reads, relative to root,
// skipping skipDirs.
func Walk(root string, skipDirs []string) ([]string, error) {
	skip := map[string]bool{}
	for _, d := range skipDirs {
		skip[d] = true
	}
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			if p != root && skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}
