package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jsnjack/secscan/internal/discover"
	"github.com/jsnjack/secscan/internal/inventory"
	"github.com/jsnjack/secscan/internal/report"
)

func TestDescribeFiles(t *testing.T) {
	found := []discover.File{
		{Path: "src/package-lock.json", Ecosystem: discover.NPM, Lockfile: true},
		{Path: "src/package.json", Ecosystem: discover.NPM, CoveredBy: "src/package-lock.json"},
		{Path: "src/ui/package.json", Ecosystem: discover.NPM, CoveredBy: "src/package-lock.json"},
		{Path: "app/go.mod", Ecosystem: discover.Go, Lockfile: true},
		{Path: "app/go.sum", Ecosystem: discover.Go, CoveredBy: "app/go.mod"},
		{Path: "ci/requirements.txt", Ecosystem: discover.Python, Lockfile: true, Declared: 2, Unpinned: []string{"requests"}},
		{Path: "tools/package.json", Ecosystem: discover.NPM, Declared: 3},
		{Path: "Containerfile", Ecosystem: discover.Container, Images: []discover.Image{
			{Ref: "quay.io/fedora/fedora:44"},
			{Ref: "app-base", Skip: discover.SkipLocal},
		}},
	}
	pkg := func(eco, path string) inventory.Package {
		return inventory.Package{Ecosystem: eco, Paths: []string{"/" + path}, Shipped: true}
	}
	testOnly := pkg(inventory.Go, "app/go.mod")
	testOnly.Shipped = false
	devOnly := pkg(inventory.NPM, "src/package-lock.json")
	devOnly.Shipped = false
	pkgs := []inventory.Package{
		pkg(inventory.NPM, "src/package-lock.json"),
		pkg(inventory.NPM, "src/package-lock.json"),
		devOnly,
		devOnly,
		pkg(inventory.Go, "app/go.mod"),
		testOnly,
		pkg(inventory.Python, "ci/requirements.txt"),
		pkg(inventory.Java, "util/tunnel.jar"),
	}
	bases := []*baseImage{{Ref: "quay.io/fedora/fedora:44", Files: []string{"Containerfile"}, Packages: 147}}
	byPath := map[string]report.File{}
	for _, f := range describeFiles(found, pkgs, bases) {
		byPath[f.Path] = f
	}
	cases := []struct {
		path     string
		packages int
		note     string
		warn     bool
	}{
		{"src/package-lock.json", 2, "2 more for development only, not shipped · pins package.json, ui/package.json", false},
		{"app/go.mod", 1, "1 more for tests only, not shipped · checksums in go.sum", false},
		{"ci/requirements.txt", 2, "1 not pinned, versions chosen at install time: requests", true},
		{"tools/package.json", 3, "no lockfile: versions chosen at install time, not checked", true},
		{"util/tunnel.jar", 1, "", false},
		{"quay.io/fedora/fedora:44", 147, "base image of Containerfile", false},
		{"1 Containerfile", -1, "1 base image read · 1 image built locally", false},
	}
	for _, c := range cases {
		f, ok := byPath[c.path]
		if !ok {
			t.Errorf("no line for %s in %v", c.path, byPath)
			continue
		}
		if f.Packages != c.packages || f.Note != c.note || f.Warn != c.warn {
			t.Errorf("%s: got %d packages, note %q, warn %v; want %d, %q, %v", c.path, f.Packages, f.Note, f.Warn, c.packages, c.note, c.warn)
		}
	}
	for _, covered := range []string{"src/package.json", "app/go.sum"} {
		if _, ok := byPath[covered]; ok {
			t.Errorf("%s has its own line; its lockfile's line names it", covered)
		}
	}
	if f := byPath["util/tunnel.jar"]; f.Ecosystem != inventory.Java {
		t.Errorf("util/tunnel.jar is in %q, want java", f.Ecosystem)
	}
	if got := listPaths("Containerfile", []string{"a/x", "b/y"}); !strings.HasPrefix(got, "a/x") {
		t.Errorf("listPaths at the top directory = %q", got)
	}
}

func TestGoTestOnly(t *testing.T) {
	root := t.TempDir()
	mod := "module example.com/app\n\ngo 1.26\n\nrequire (\n\tgithub.com/gorilla/websocket v1.5.3\n\tgolang.org/x/net v0.59.0 // indirect\n)\n\nreplace golang.org/x/net => example.com/fork/net v0.59.1\n"
	if err := os.MkdirAll(filepath.Join(root, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app", "go.mod"), []byte(mod), 0o644); err != nil {
		t.Fatal(err)
	}
	mk := func(name, file string) inventory.Package {
		return inventory.Package{Ecosystem: inventory.Go, Name: name, Version: "v1.0.0", Paths: []string{file}, Shipped: true}
	}
	pkgs := []inventory.Package{
		mk("github.com/gorilla/websocket", "/app/go.mod"),
		mk("example.com/fork/net", "/app/go.mod"), // a replacement
		mk("github.com/stretchr/testify", "/app/go.mod"),
		mk("github.com/stretchr/testify", "/bin/app"), // linked into a binary: shipped
		mk("github.com/kr/pretty", "/missing/go.mod"), // go.mod not readable: shipped
	}
	refs := goTestOnly(root, pkgs)
	want := []inventory.ModuleRef{{File: "/app/go.mod", Ecosystem: inventory.Go, Module: "github.com/stretchr/testify", Version: "v1.0.0"}}
	if !reflect.DeepEqual(refs, want) {
		t.Fatalf("goTestOnly = %v, want %v", refs, want)
	}
	markTestOnly(pkgs, refs)
	for i, shipped := range []bool{true, true, false, true, true} {
		if pkgs[i].Shipped != shipped {
			t.Errorf("%s in %v: shipped %v, want %v", pkgs[i].Name, pkgs[i].Paths, pkgs[i].Shipped, shipped)
		}
	}
}

func TestMarkTestOnlyNPM(t *testing.T) {
	mk := func(name string, files ...string) inventory.Package {
		return inventory.Package{Ecosystem: inventory.NPM, Name: name, Version: "1.0.0", Paths: files, Shipped: true}
	}
	pkgs := []inventory.Package{
		mk("glob", "/package-lock.json"),
		mk("glob", "/package-lock.json", "/web/package-lock.json"), // shipped from web/
		mk("left-pad", "/package-lock.json"),
	}
	markTestOnly(pkgs, []inventory.ModuleRef{
		{File: "/package-lock.json", Ecosystem: inventory.NPM, Module: "glob", Version: "1.0.0"},
		{File: "/package-lock.json", Ecosystem: inventory.Go, Module: "left-pad", Version: "1.0.0"}, // another ecosystem
	})
	for i, shipped := range []bool{false, true, true} {
		if pkgs[i].Shipped != shipped {
			t.Errorf("%s in %v: shipped %v, want %v", pkgs[i].Name, pkgs[i].Paths, pkgs[i].Shipped, shipped)
		}
	}
}
