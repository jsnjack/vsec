package engine

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jsnjack/vsec/internal/inventory"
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

// The saved SBOM records the image by repository and digest, whether the scan
// named it by a tag or by a digest.
func TestRepoDigestOf(t *testing.T) {
	const digest = "sha256:4c1d2b5e1c1a0f3f0e8e2b6c6f1f2d4a9b7e5c3d1f0a9b8c7d6e5f4a3b2c1d0e"
	cases := []struct{ ref, want string }{
		{"quay.io/org/app:v1.4.2", "quay.io/org/app@" + digest},
		{"quay.io/org/app@" + digest, "quay.io/org/app@" + digest},
		{"quay.io/org/app:v1.4.2@" + digest, "quay.io/org/app@" + digest},
		{"registry.example.com:5000/team/app:v1", "registry.example.com:5000/team/app@" + digest},
		{"nginx:1.27", "index.docker.io/library/nginx@" + digest},
	}
	for _, c := range cases {
		t.Run(c.ref, func(t *testing.T) {
			got, err := repoDigestOf(c.ref, digest)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("repoDigestOf = %s, want %s", got, c.want)
			}
		})
	}
}
