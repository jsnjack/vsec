package scan

import (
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
		return inventory.Package{Ecosystem: eco, Paths: []string{"/" + path}}
	}
	pkgs := []inventory.Package{
		pkg(inventory.NPM, "src/package-lock.json"),
		pkg(inventory.NPM, "src/package-lock.json"),
		pkg(inventory.Go, "app/go.mod"),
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
		{"src/package-lock.json", 2, "pins package.json, ui/package.json", false},
		{"app/go.mod", 1, "checksums in go.sum", false},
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
