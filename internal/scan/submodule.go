package scan

import (
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"go/version"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/gitrepo"
)

// superproject is a repository whose commit records submodules.
type superproject struct {
	prefix   string // its directory in the export
	clone    string // its cache clone
	commit   string
	address  string // what its relative submodule addresses start from
	checkout string // the user's checkout of it, only read, or ""
}

// submodule is a submodule whose files the export does not hold yet.
type submodule struct {
	gitrepo.Submodule
	path string // in the export
	in   *superproject
}

// submodules lists the submodules the commit of p records.
func (p *superproject) submodules(ctx context.Context) ([]submodule, error) {
	var subs []gitrepo.Submodule
	err := readClone(p.clone, func() (err error) {
		subs, err = gitrepo.Submodules(ctx, p.clone, p.commit)
		return err
	})
	var out []submodule
	for _, s := range subs {
		out = append(out, submodule{Submodule: s, path: path.Join(p.prefix, s.Path), in: p})
	}
	return out, err
}

// addSubmodules puts the submodules that the commit's Go modules read into the
// export, at the commits it records: git archive leaves an empty directory for
// each, and the go command cannot load a module whose go.mod replaces a
// dependency with one. The others are not fetched, because a repository can
// have many large ones.
//
// The packages submodules hold stay out of the inventory, as in a directory
// scan (listTree): only the go command reads their files.
func (r *fetchedRepo) addSubmodules(ctx context.Context, env *Env, task *display.Task) error {
	top := &superproject{prefix: ".", clone: r.dir, commit: r.commit, address: r.base, checkout: r.target.From}
	left, err := top.submodules(ctx)
	if err != nil {
		return err
	}
	var modules []goModule // still to look at
	seen := map[string]bool{}
	for _, f := range r.files.tree.files {
		if path.Base(f) == "go.mod" {
			modules = append(modules, goModule{dir: path.Dir(f), main: true})
			seen[path.Dir(f)] = true
		}
	}
next:
	for len(modules) > 0 && len(left) > 0 {
		m := modules[0]
		inside := slices.ContainsFunc(left, func(s submodule) bool { return within(m.dir, s.path) })
		reads, err := m.reads(r.files.dir, inside)
		if err != nil {
			return err
		}
		for _, d := range reads {
			i := slices.IndexFunc(left, func(s submodule) bool { return within(s.path, d.dir) })
			if i >= 0 {
				s := left[i]
				nested, err := r.addSubmodule(ctx, env, s, path.Join(m.dir, "go.mod"), task)
				if err != nil {
					return err
				}
				left = append(slices.Delete(left, i, i+1), nested...)
				r.files.tree.exclude = append(r.files.tree.exclude, excludePath(s.path))
				continue next // m again: the submodule's files can need more
			}
			if d.module && !seen[d.dir] {
				seen[d.dir] = true
				modules = append(modules, goModule{dir: d.dir})
			}
		}
		modules = modules[1:]
	}
	for _, s := range left {
		r.files.left = append(r.files.left, s.path)
	}
	return nil
}

// addSubmodule fetches s into vsec's cache clone of its repository, writes its
// files to its place in the export, and returns the submodules nested in it.
// goMod is the go.mod that needs it.
func (r *fetchedRepo) addSubmodule(ctx context.Context, env *Env, s submodule, goMod string, task *display.Task) ([]submodule, error) {
	fail := func(err error, fix string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return datasync.WithFix(fmt.Errorf("%s needs the git submodule %s, which vsec cannot fetch: %w", goMod, s.path, err), fix)
	}
	var address string
	err := readClone(s.in.clone, func() (err error) {
		address, err = gitrepo.SubmoduleURL(ctx, s.in.clone, s.in.commit, s.Path, s.in.address)
		return err
	})
	switch {
	case errors.Is(err, gitrepo.ErrNoSubmoduleURL), errors.Is(err, gitrepo.ErrBadSubmoduleURL):
		return nil, fail(err, "give the submodule an https or ssh address in .gitmodules, and scan the commit with that change")
	case err != nil:
		return nil, fail(err, "")
	}
	address = withoutLogin(address)
	p := &superproject{prefix: s.path, clone: gitrepo.CloneDir(env.CacheDir, config.NormalizeRemote(address)), commit: s.Commit, address: address}
	if s.in.checkout != "" {
		dir := filepath.Join(s.in.checkout, filepath.FromSlash(s.Path))
		// Without its .git it is not checked out.
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			p.checkout = dir
		}
	}
	task.Status("fetching submodule " + s.path + " from " + address)
	if err := p.fetch(ctx); err != nil {
		fix := "check that git can read it: git ls-remote " + address
		switch {
		case errors.Is(err, gitrepo.ErrNoCommit):
			fix = "push the commit to the submodule's repository"
		case p.checkout != "" && plainPath.MatchString(p.checkout):
			fix = "fetch the commit into the clone's submodule: git -C " + p.checkout + " fetch origin " + s.Commit
		}
		return nil, fail(err, fix)
	}
	if err := readClone(p.clone, func() error { return gitrepo.Archive(ctx, p.clone, p.commit, r.files.dir, s.path) }); err != nil {
		return nil, fail(err, "")
	}
	return p.submodules(ctx)
}

// plainPath matches a path a shell takes literally.
var plainPath = regexp.MustCompile(`^[\w./~+@%,:=-]+$`)

// fetch makes the cache clone hold the commit: from the user's checkout when it
// has the commit, which needs no network or login, or else from the address.
func (p *superproject) fetch(ctx context.Context) error {
	if p.checkout != "" {
		err := gitrepo.FetchCommit(ctx, p.clone, p.checkout, p.commit, gitrepo.FromDisk)
		if err == nil {
			return nil
		}
		traceErr("fetch submodule from the checkout", err)
	}
	return gitrepo.FetchCommit(ctx, p.clone, p.address, p.commit, gitrepo.FromRemote)
}

// goModule is a Go module in an export. A main module is one the scan checks;
// any other is a directory that a main module's go.mod replaces a module with.
type goModule struct {
	dir  string
	main bool
}

// goRead is a directory of the export that the go command reads for a module.
type goRead struct {
	dir    string
	module bool // it holds a module of its own
}

// reads lists the directories outside its own files that the go command reads
// for m, where a submodule can be: its vendor directory, the directories its
// go.mod replaces modules with, and with imports the packages of m that m
// imports. A go.mod that cannot be read lists none, because the scan fails on
// it with the reason.
//
// go.work plays no part: Syft and govulncheck both check a module without it.
func (m goModule) reads(root string, imports bool) ([]goRead, error) {
	dir := filepath.Join(root, filepath.FromSlash(m.dir))
	file := filepath.Join(dir, "go.mod")
	data, err := os.ReadFile(file) // #nosec G304 -- a file of the export
	if err != nil {
		return nil, nil
	}
	mf, err := modfile.Parse(file, data, nil)
	if err != nil || mf.Module == nil {
		return nil, nil
	}
	required := map[string]string{}
	for _, r := range mf.Require {
		required[r.Mod.Path] = r.Mod.Version
	}
	var out []goRead
	if m.main { // go ignores the replace lines of any other module
		out = append(out, goRead{dir: path.Join(m.dir, "vendor")})
		// Go 1.17 and later list every module a build needs, so a replacement
		// of any other is not read. Earlier ones leave out indirect ones.
		listsAll := mf.Go != nil && version.Compare("go"+mf.Go.Version, "go1.17") >= 0
		_, err := os.Stat(filepath.Join(dir, "vendor", "modules.txt"))
		vendored := err == nil // go then reads the copies in vendor
		for _, r := range mf.Replace {
			v, ok := required[r.Old.Path]
			used := ok && (r.Old.Version == "" || r.Old.Version == v) || !listsAll
			if r.New.Version == "" && !path.IsAbs(r.New.Path) && used && !vendored {
				out = append(out, goRead{dir: path.Join(m.dir, r.New.Path), module: true})
			}
		}
	}
	if imports {
		own, err := ownImports(dir, mf.Module.Mod.Path, required)
		if err != nil {
			return nil, err
		}
		for _, p := range own {
			out = append(out, goRead{dir: path.Join(m.dir, p)})
		}
	}
	return out, nil
}

// ownImports lists the packages of the module in dir that its own files import,
// tests aside, as directories relative to dir. A package of a required module
// whose path starts with the module's, such as example.com/app/sdk, is not its
// own.
func ownImports(dir, module string, required map[string]string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p == dir {
				return nil
			}
			_, err := os.Lstat(filepath.Join(p, "go.mod"))
			if err == nil || name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir // as the go command does
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return nil // govulncheck reports it if the build has the file
		}
		for _, imp := range f.Imports {
			pkg, err := strconv.Unquote(imp.Path.Value)
			rel, ok := strings.CutPrefix(pkg, module+"/")
			if err != nil || !ok || slices.Contains(out, rel) {
				continue
			}
			other := false
			for r := range required {
				other = other || len(r) > len(module) && within(r, pkg)
			}
			if !other {
				out = append(out, rel)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the imports of %s: %w", module, err)
	}
	return out, nil
}

// within reports whether the slash-separated path p is dir or below it.
func within(dir, p string) bool {
	return dir == "." && p != ".." && !strings.HasPrefix(p, "../") || p == dir || strings.HasPrefix(p, dir+"/")
}
