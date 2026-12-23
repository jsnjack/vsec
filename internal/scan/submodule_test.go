package scan

import (
	"context"
	"fmt"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/gitrepo"
	"github.com/jsnjack/vsec/internal/govuln/govulntest"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/target"
)

// gitServer serves git repositories over HTTP, because vsec takes no submodule
// from a file:// address.
type gitServer struct {
	url string // http://127.0.0.1:PORT
	dir string
}

func newGitServer(t *testing.T) *gitServer {
	t.Helper()
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	s := &gitServer{dir: t.TempDir()}
	srv := httptest.NewServer(&cgi.Handler{
		Path: filepath.Join(strings.TrimSpace(string(out)), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + s.dir, "GIT_HTTP_EXPORT_ALL=1"},
	})
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// push serves files as the repository name, such as acme/shop, with the
// submodules subs (path to commit) recorded in it, and returns its commit.
func (s *gitServer) push(t *testing.T, name string, files, subs map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	for f, data := range files {
		writeFile(t, filepath.Join(dir, f), data)
	}
	git(t, dir, "add", ".")
	for p, commit := range subs {
		git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+commit+","+p)
	}
	git(t, dir, "commit", "-q", "-m", "first")
	git(t, dir, "clone", "-q", "--bare", dir, filepath.Join(s.dir, name+".git"))
	return git(t, dir, "rev-parse", "HEAD")
}

func (s *gitServer) target(name, ref string) target.Target {
	repo := s.url + "/" + name + ".git"
	return target.Target{Kind: target.Repo, Input: repo + "@" + ref, Repo: repo, Ref: ref}
}

// gitmodules is a .gitmodules file of path and address pairs.
func gitmodules(pairs ...string) string {
	var b strings.Builder
	for i := 0; i < len(pairs); i += 2 {
		fmt.Fprintf(&b, "[submodule %q]\n\tpath = %s\n\turl = %s\n", pairs[i], pairs[i], pairs[i+1])
	}
	return b.String()
}

const (
	replacesLib = "module example.com/shop\n\ngo 1.24\n\nrequire example.com/lib v0.0.0\n\nreplace example.com/lib => ./third_party/lib\n"
	usesLib     = "package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.Do() }\n"
	libMod      = "module example.com/lib\n\ngo 1.24\n"
	libGo       = "package lib\n\nfunc Do() {}\n"
	noDepsMod   = "module example.com/shop\n\ngo 1.24\n"
)

// A commit whose go.mod replaces a module with a submodule gives the same
// inventory however it is read: as REPO@REF, as the merge base of vsec diff
// --base, and as a clone with the submodule checked out. govulncheck follows
// calls through the submodule's code, and the packages the submodule lists for
// itself are in none of them.
func TestSubmoduleInventory(t *testing.T) {
	ctx := context.Background()
	proxy, goSum := govulntest.LibProxy(t)
	govulntest.IsolateGo(t, proxy)
	srv := newGitServer(t)
	inner := srv.push(t, "acme/inner", map[string]string{
		"go.mod":   "module example.com/inner\n\ngo 1.24\n\nrequire example.com/lib v1.0.0\n",
		"inner.go": "package inner\n\nimport \"example.com/lib\"\n\nfunc Do() { lib.Hello() }\n",
		"go.sum":   goSum, "requirements.txt": "sublib==1.0.0\n",
	}, nil)
	commit := srv.push(t, "acme/shop", map[string]string{
		".gitmodules": gitmodules("third_party/inner", "../inner.git"),
		"go.mod": "module example.com/shop\n\ngo 1.24\n\nrequire example.com/inner v0.0.0\n\nrequire example.com/lib v1.0.0 // indirect\n\n" +
			"replace example.com/inner => ./third_party/inner\n",
		"main.go": "package main\n\nimport \"example.com/inner\"\n\nfunc main() { inner.Do() }\n",
		"go.sum":  goSum, "requirements.txt": "applib==1.0.0\n",
	}, map[string]string{"third_party/inner": inner})

	clone := filepath.Join(t.TempDir(), "shop")
	git(t, t.TempDir(), "clone", "-q", "--recurse-submodules", srv.url+"/acme/shop.git", clone)
	base, err := MergeBase(ctx, clone, "main")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"go example.com/lib v1.0.0 [/go.mod] true", "python applib 1.0.0 [/requirements.txt] true"}
	for _, c := range []struct {
		name string
		t    target.Target
	}{
		{"a clone with the submodule", target.Target{Kind: target.Directory, Input: clone}},
		{"REPO@REF", srv.target("acme/shop", "main")},
		{"the merge base", base},
	} {
		t.Run(c.name, func(t *testing.T) {
			env, d := scanEnv(t) // its own archive: the three share a key
			d.GoDB = filepath.Join("..", "govuln", "testdata", "db")
			if _, err := RunAll(ctx, env, d, []target.Target{c.t}); err != nil {
				t.Fatal(err)
			}
			m, err := env.Archive.Source("shop", commit)
			if err != nil || m == nil {
				t.Fatalf("the saved inventory of %s: %v, %v", commit, m, err)
			}
			u, err := unitFromManifest(m)
			if err != nil {
				t.Fatal(err)
			}
			if got := packageLines(u.Packages); !slices.Equal(got, want) {
				t.Errorf("packages %q, want %q", got, want)
			}
			if !slices.ContainsFunc(u.Source, func(f findings.Finding) bool {
				return f.ID == "CVE-2099-0004" && f.Reachability == findings.ReachCalled
			}) {
				t.Errorf("govulncheck found %+v, want CVE-2099-0004 called through the submodule", u.Source)
			}
		})
	}
}

func packageLines(pkgs []inventory.Package) []string {
	var out []string
	for _, p := range pkgs {
		out = append(out, fmt.Sprintf("%s %s %s %v %v", p.Ecosystem, p.Name, p.Version, p.Paths, p.Shipped))
	}
	slices.Sort(out)
	return out
}

// Only the submodules a Go module reads are fetched, because a repository can
// have many large ones that nothing here needs, some of them private.
func TestAddSubmodules(t *testing.T) {
	ctx := context.Background()
	srv := newGitServer(t)
	core := srv.push(t, "acme/core", map[string]string{"core.go": "package core\n"}, nil)
	pkgs := srv.push(t, "acme/pkgs", map[string]string{"api/api.go": "package api\n"}, nil)
	lib := srv.push(t, "acme/lib", map[string]string{"go.mod": libMod, "lib.go": libGo, "sub/go.mod": "module example.com/sub\n"}, nil)
	outer := srv.push(t, "acme/outer", map[string]string{
		".gitmodules": gitmodules("core", "../core.git", "docs", "../nowhere.git"),
		"go.mod":      libMod, "lib.go": "package lib\n\nimport _ \"example.com/lib/core\"\n",
	}, map[string]string{"core": core, "docs": core})

	const module, unread = "third_party/lib", "docs"
	replace := func(goVersion, require, to string) string {
		return "module example.com/shop\n\ngo " + goVersion + "\n\n" + require + "\nreplace example.com/lib => " + to + "\n"
	}
	const needs = "require example.com/lib v0.0.0\n"
	cases := []struct {
		name   string
		files  map[string]string
		subs   map[string]string // path to commit
		urls   []string
		filled []string // the submodules in the export
	}{
		{"a replacement", map[string]string{"go.mod": replacesLib}, map[string]string{module: lib},
			[]string{module, "../lib.git"}, []string{module}},
		{"a module below the top", map[string]string{"app/go.mod": replace("1.24", needs, "../third_party/lib")}, map[string]string{module: lib},
			[]string{module, "../lib.git"}, []string{module}},
		{"a directory inside the submodule", map[string]string{"go.mod": replace("1.24", needs, "./third_party/lib/sub")}, map[string]string{module: lib},
			[]string{module, "../lib.git"}, []string{module}},
		{"a submodule in the submodule", map[string]string{"go.mod": replacesLib}, map[string]string{module: outer},
			[]string{module, "../outer.git"}, []string{module, module + "/core"}},
		{"an imported package", map[string]string{"go.mod": noDepsMod, "main.go": "package main\n\nimport _ \"example.com/shop/gen/api\"\n"}, map[string]string{"gen": pkgs},
			[]string{"gen", "../pkgs.git"}, []string{"gen"}},
		{"the vendor directory", map[string]string{"go.mod": noDepsMod}, map[string]string{"vendor": pkgs},
			[]string{"vendor", "../pkgs.git"}, []string{"vendor"}},
		{"an indirect replacement before Go 1.17", map[string]string{"go.mod": replace("1.16", "", "./third_party/lib")}, map[string]string{module: lib},
			[]string{module, "../lib.git"}, []string{module}},

		{"a replacement no build needs", map[string]string{"go.mod": replace("1.24", "", "./third_party/lib")}, map[string]string{module: lib},
			[]string{module, "../nowhere.git"}, nil},
		{"a vendored replacement", map[string]string{"go.mod": replacesLib, "vendor/modules.txt": "# example.com/lib v0.0.0 => ./third_party/lib\n"}, map[string]string{module: lib},
			[]string{module, "../nowhere.git"}, nil},
		{"go.work", map[string]string{"go.mod": noDepsMod, "go.work": "go 1.24\n\nuse (\n\t.\n\t./third_party/lib\n)\n"}, map[string]string{module: lib},
			[]string{module, "../nowhere.git"}, nil},
		{"a required module at the submodule's path", map[string]string{"go.mod": noDepsMod + "\nrequire example.com/shop/sdk v1.0.0\n", "main.go": "package main\n\nimport _ \"example.com/shop/sdk/api\"\n"}, map[string]string{"sdk": pkgs},
			[]string{"sdk", "../nowhere.git"}, nil},
		{"an import of a test", map[string]string{"go.mod": noDepsMod, "main_test.go": "package main\n\nimport _ \"example.com/shop/gen/api\"\n"}, map[string]string{"gen": pkgs},
			[]string{"gen", "../nowhere.git"}, nil},
		{"no Go module", map[string]string{"requirements.txt": "applib==1.0.0\n"}, map[string]string{module: lib},
			[]string{module, "../nowhere.git"}, nil},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Every repository also has a submodule nothing reads.
			c.files[".gitmodules"] = gitmodules(append(c.urls, unread, "../nowhere.git")...)
			c.subs[unread] = core
			name := fmt.Sprintf("acme/shop%d", i)
			srv.push(t, name, c.files, c.subs)
			env, _ := scanEnv(t)
			r, err := fetchRepo(ctx, env, srv.target(name, "main"))
			if err != nil {
				t.Fatal(err)
			}
			if err := r.export(ctx); err != nil {
				t.Fatal(err)
			}
			defer r.removeExport()
			if err := r.addSubmodules(ctx, env, env.Display.Task("source", "Source")); err != nil {
				t.Fatal(err)
			}
			paths := []string{module, module + "/core", module + "/docs", "gen", "vendor", "sdk", unread}
			for _, p := range paths {
				entries, err := os.ReadDir(filepath.Join(r.files.dir, p))
				want := slices.Contains(c.filled, p) || p == "vendor" && c.files["vendor/modules.txt"] != ""
				if got := err == nil && len(entries) > 0; got != want {
					t.Errorf("the export holds the files of %s = %v, want %v", p, got, want)
				}
				if got := slices.Contains(r.files.tree.exclude, "./"+p); got != slices.Contains(c.filled, p) {
					t.Errorf("%s is excluded = %v; excluded: %q", p, got, r.files.tree.exclude)
				}
			}
			if !slices.Contains(r.files.left, unread) {
				t.Errorf("left out %q, want %s in it", r.files.left, unread)
			}
		})
	}
}

// A submodule a Go module needs and vsec cannot fetch fails the scan with the
// reason and a fix, and nothing is saved, so the commit never reads as clean.
func TestSubmoduleNotFetched(t *testing.T) {
	ctx := context.Background()
	srv := newGitServer(t)
	lib := srv.push(t, "acme/lib", map[string]string{"go.mod": libMod, "lib.go": libGo}, nil)
	marker := filepath.Join(t.TempDir(), "marker")
	const module, missing = "third_party/lib", "1111111111111111111111111111111111111111"
	const useHTTPS = "give the submodule an https or ssh address in .gitmodules, and scan the commit with that change"
	cases := []struct{ name, gitmodules, commit, want, fix string }{
		{"no .gitmodules", "", lib, ".gitmodules gives no address for it", useHTTPS},
		{"another submodule's address", gitmodules("other", "../lib.git"), lib, ".gitmodules gives no address for it", useHTTPS},
		{"a local repository", gitmodules(module, "file://"+srv.dir+"/acme/lib.git"), lib, "not an https or ssh address", useHTTPS},
		{"a local path", gitmodules(module, srv.dir+"/acme/lib.git"), lib, "not an https or ssh address", useHTTPS},
		{"a command", gitmodules(module, "ext::sh -c touch% "+marker), lib, "not an https or ssh address", useHTTPS},
		{"an option", gitmodules(module, "--upload-pack=touch "+marker), lib, "not an https or ssh address", useHTTPS},
		{"a repository that is not there", gitmodules(module, "../gone.git"), lib, "/acme/gone.git", "check that git can read it: git ls-remote " + srv.url + "/acme/gone.git"},
		{"a commit never pushed", gitmodules(module, "../lib.git"), missing, "has no commit " + missing, "push the commit to the submodule's repository"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"go.mod": replacesLib, "main.go": usesLib}
			if c.gitmodules != "" {
				files[".gitmodules"] = c.gitmodules
			}
			name := fmt.Sprintf("acme/shop%d", i)
			commit := srv.push(t, name, files, map[string]string{module: c.commit})
			env, d := scanEnv(t)
			_, err := RunAll(ctx, env, d, []target.Target{srv.target(name, "main")})
			if err == nil {
				t.Fatal("the scan succeeded")
			}
			for _, w := range []string{"go.mod needs the git submodule third_party/lib, which vsec cannot fetch: ", c.want} {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q, want it to say %q", err, w)
				}
			}
			if f := datasync.FixOf(err); f != c.fix {
				t.Errorf("fix %q, want %q", f, c.fix)
			}
			if m, err := env.Archive.Source(filepath.Base(name), commit); err != nil || m != nil {
				t.Errorf("saved %v, %v; want nothing", m, err)
			}
		})
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("git ran the command in the address: %v", err)
	}
}

// The merge base's submodules come from the clone's own checkout of them when
// it has the commit, so a login only that clone has is enough. vsec only reads
// it, and says how to fetch a commit it lacks.
func TestSubmoduleFromCheckout(t *testing.T) {
	ctx := context.Background()
	srv := newGitServer(t)
	lib := srv.push(t, "acme/lib", map[string]string{"go.mod": libMod, "lib.go": libGo}, nil)
	srv.push(t, "acme/shop", map[string]string{
		".gitmodules": gitmodules("third_party/lib", "../lib.git"), "go.mod": replacesLib, "main.go": usesLib,
	}, map[string]string{"third_party/lib": lib})
	clone := filepath.Join(t.TempDir(), "shop")
	git(t, t.TempDir(), "clone", "-q", "--recurse-submodules", srv.url+"/acme/shop.git", clone)
	checkout := filepath.Join(clone, "third_party", "lib")
	if err := os.Rename(filepath.Join(srv.dir, "acme", "lib.git"), filepath.Join(srv.dir, "acme", "private.git")); err != nil {
		t.Fatal(err)
	}
	add := func(ref string) (string, error) {
		env, _ := scanEnv(t)
		base, err := MergeBase(ctx, clone, ref)
		if err != nil {
			t.Fatal(err)
		}
		r, err := fetchRepo(ctx, env, base)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.export(ctx); err != nil {
			t.Fatal(err)
		}
		defer r.removeExport()
		if err := r.addSubmodules(ctx, env, env.Display.Task("source", "Source")); err != nil {
			return "", err
		}
		data, err := os.ReadFile(filepath.Join(r.files.dir, "third_party", "lib", "lib.go"))
		return string(data), err
	}
	refs := git(t, checkout, "for-each-ref")
	if got, err := add("main"); err != nil || got != libGo {
		t.Errorf("lib.go in the export = %q, %v; want the checkout's", got, err)
	}
	if after := git(t, checkout, "for-each-ref"); after != refs {
		t.Errorf("the refs of the checkout changed from %q to %q", refs, after)
	}

	const missing = "1111111111111111111111111111111111111111"
	git(t, clone, "update-index", "--cacheinfo", "160000,"+missing+",third_party/lib")
	git(t, clone, "commit", "-q", "-m", "a submodule commit the checkout lacks")
	want := "fetch the commit into the clone's submodule: git -C " + checkout + " fetch origin " + missing
	if _, err := add("HEAD"); err == nil || datasync.FixOf(err) != want {
		t.Errorf("a commit the checkout lacks: %v, fix %q; want the fix %q", err, datasync.FixOf(err), want)
	}
}

// A Go module can need a submodule in a way vsec does not see, such as for a C
// header. When a module does not load, the scan fails and its fix names the
// submodules left out.
func TestSubmoduleLeftOutIsNamed(t *testing.T) {
	ctx := context.Background()
	proxy, goSum := govulntest.LibProxy(t)
	govulntest.IsolateGo(t, proxy)
	srv := newGitServer(t)
	web := srv.push(t, "acme/web", map[string]string{"index.html": "<p>shop\n"}, nil)
	srv.push(t, "acme/shop", map[string]string{
		".gitmodules": gitmodules("web", "../web.git"), "go.mod": noDepsMod + "\nrequire example.com/lib v1.0.0\n", "go.sum": goSum,
		"main.go": "package main\n\nimport (\n\t_ \"example.com/absent\"\n\t\"example.com/lib\"\n)\n\nfunc main() { lib.Hello() }\n",
	}, map[string]string{"web": web})
	env, d := scanEnv(t)
	d.GoDB = filepath.Join("..", "govuln", "testdata", "db")
	_, err := RunAll(ctx, env, d, []target.Target{srv.target("acme/shop", "main")})
	want := "if the Go module needs a file of a git submodule vsec left out (web), scan a clone that has it checked out"
	if err == nil || datasync.FixOf(err) != want {
		t.Errorf("error %v, fix %q; want the fix %q", err, datasync.FixOf(err), want)
	}
}

// A submodule can be another commit of its own repository, whose cache clone
// is then read and fetched into in turn.
func TestSubmoduleOfTheSameRepository(t *testing.T) {
	ctx := context.Background()
	srv := newGitServer(t)
	lib := srv.push(t, "acme/shop", map[string]string{"go.mod": libMod, "lib.go": libGo}, nil)
	dir := filepath.Join(t.TempDir(), "shop")
	bare := filepath.Join(srv.dir, "acme", "shop.git")
	git(t, t.TempDir(), "clone", "-q", bare, dir)
	git(t, dir, "checkout", "-q", "-b", "app")
	writeFile(t, filepath.Join(dir, "go.mod"), replacesLib)
	writeFile(t, filepath.Join(dir, ".gitmodules"), gitmodules("third_party/lib", "../shop.git"))
	git(t, dir, "add", ".")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+lib+",third_party/lib")
	git(t, dir, "commit", "-q", "-m", "app")
	git(t, dir, "push", "-q", "origin", "app")
	env, _ := scanEnv(t)
	r, err := fetchRepo(ctx, env, srv.target("acme/shop", "app"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.export(ctx); err != nil {
		t.Fatal(err)
	}
	defer r.removeExport()
	if err := r.addSubmodules(ctx, env, env.Display.Task("source", "Source")); err != nil {
		t.Fatal(err)
	}
	if clones, err := filepath.Glob(filepath.Join(env.CacheDir, "git", "*", "*", "*.git")); err != nil || len(clones) != 1 || clones[0] != gitrepo.CloneDir(env.CacheDir, "127.0.0.1/acme/shop") {
		t.Errorf("cache clones %q, %v; want the repository's alone", clones, err)
	}
	if _, err := os.Stat(filepath.Join(r.files.dir, "third_party", "lib", "lib.go")); err != nil {
		t.Error(err)
	}
}
