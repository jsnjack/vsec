package engine

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jsnjack/secscan/internal/inventory"
)

// CatalogDir keeps npm development dependencies and names the lockfile entries
// that are only for development, whatever the lockfile format.
func TestCatalogDirNPMDevOnly(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		// glob 13.0.6 is a development dependency here, and reached from a
		// runtime dependency in web/: dev-only in this file alone.
		"package-lock.json": `{"name": "root", "lockfileVersion": 3, "packages": {
			"": {"name": "root", "dependencies": {"left-pad": "1.3.0"}, "devDependencies": {"glob": "13.0.6"}},
			"node_modules/left-pad": {"version": "1.3.0"},
			"node_modules/glob": {"version": "13.0.6", "dev": true},
			"node_modules/minimatch": {"version": "10.2.6", "dev": true},
			"node_modules/rimraf/node_modules/glob": {"version": "7.2.3", "dev": true},
			"node_modules/wrap/node_modules/glob": {"version": "7.2.3"}
		}}`,
		"web/package-lock.json": `{"name": "web", "lockfileVersion": 3, "packages": {
			"": {"name": "web", "dependencies": {"glob": "13.0.6"}},
			"node_modules/glob": {"version": "13.0.6"}
		}}`,
		// yarn.lock records no development flag: Syft reads it from the
		// package.json at the root of the scan, for every yarn.lock.
		"package.json": `{"name": "root", "dependencies": {"ms": "2.1.3"}, "devDependencies": {"chai": "4.3.10"}}`,
		"yarn.lock":    "# yarn lockfile v1\n\n\nchai@4.3.10:\n  version \"4.3.10\"\n\nms@2.1.3:\n  version \"2.1.3\"\n",
		// app/ ships chai; Syft would take the root's word that it is for
		// development only.
		"app/package.json": `{"name": "app", "dependencies": {"chai": "4.3.10"}}`,
		"app/yarn.lock":    "# yarn lockfile v1\n\n\nchai@4.3.10:\n  version \"4.3.10\"\n",
	}
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s, devOnly, err := CatalogDir(context.Background(), dir, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, p := range s.Packages() {
		for _, f := range p.Paths {
			listed[f+" "+p.Name+"@"+p.Version] = true
		}
	}
	for _, want := range []string{"/package-lock.json glob@13.0.6", "/package-lock.json minimatch@10.2.6", "/yarn.lock chai@4.3.10", "/app/yarn.lock chai@4.3.10"} {
		if !listed[want] {
			t.Errorf("SBOM lacks %s; it has %v", want, listed)
		}
	}
	ref := func(file, name, version string) inventory.ModuleRef {
		return inventory.ModuleRef{File: file, Ecosystem: inventory.NPM, Module: name, Version: version}
	}
	want := []inventory.ModuleRef{
		ref("/package-lock.json", "glob", "13.0.6"),
		ref("/package-lock.json", "minimatch", "10.2.6"),
		ref("/yarn.lock", "chai", "4.3.10"),
	}
	if !reflect.DeepEqual(devOnly, want) {
		t.Errorf("dev-only entries:\n got %v\nwant %v", devOnly, want)
	}
}
