package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// otherCatalogers are Syft's catalogers that name packages in executables,
// archives and other files rather than read lockfiles, manifests or package
// databases; an unknown they record is no failure.
var otherCatalogers = []string{
	"binary-classifier-cataloger", "cargo-auditable-binary-cataloger", "deb-archive-cataloger",
	"dotnet-deps-binary-cataloger", "dotnet-portable-executable-cataloger", "elf-binary-package-cataloger",
	"file-content-cataloger", "file-digest-cataloger", "file-executable-cataloger", "file-metadata-cataloger",
	"gguf-cataloger", "go-module-binary-cataloger", "graalvm-native-image-cataloger", "java-archive-cataloger",
	"linux-kernel-cataloger", "pe-binary-package-cataloger", "php-interpreter-cataloger", "rpm-archive-cataloger",
	"safetensors-cataloger", "sbom-cataloger", "wordpress-plugins-cataloger",
}

// Every Syft cataloger is either one whose unknowns can be failures or one
// whose unknowns never are, so a Syft upgrade that adds or renames one fails
// here until it is sorted.
func TestCatalogersClassified(t *testing.T) {
	src, err := syft.GetSource(context.Background(), t.TempDir(), syft.DefaultGetSourceConfig().WithSources("dir"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeLogged(src)
	cfg := syft.DefaultCreateSBOMConfig().WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("all"))
	s, err := syft.CreateSBOM(context.Background(), src, cfg)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(s.Descriptor.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Catalogers struct{ Used []string }
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	used := config.Catalogers.Used
	if len(used) == 0 {
		t.Fatal("Syft names no catalogers")
	}
	for _, name := range used {
		manifest, other := manifestCatalogers[name], slices.Contains(otherCatalogers, name)
		if manifest == other {
			t.Errorf("cataloger %s: list it in manifestCatalogers or otherCatalogers, not in both or neither", name)
		}
	}
	for name := range manifestCatalogers {
		if !slices.Contains(used, name) {
			t.Errorf("Syft has no cataloger %s", name)
		}
	}
	for _, name := range otherCatalogers {
		if !slices.Contains(used, name) {
			t.Errorf("Syft has no cataloger %s", name)
		}
	}
}

func TestUnreadFiles(t *testing.T) {
	lockfile := file.NewCoordinates("/package-lock.json", "")
	goMod := file.NewCoordinates("/go.mod", "")
	goModule := syftpkg.Package{Name: "github.com/aaa/bbb", Version: "v1.0.0", Locations: file.NewLocationSet(file.NewLocationFromCoordinates(goMod))}
	goModule.SetID()
	cases := []struct {
		name     string
		unknowns map[file.Coordinates][]string
		pkgs     []syftpkg.Package
		want     []string // parts of the error; none for no error
	}{
		{
			name:     "a lockfile Syft could not parse",
			unknowns: map[file.Coordinates][]string{lockfile: {"javascript-lock-cataloger: failed to parse package-lock.json file: unexpected EOF"}},
			want:     []string{"/package-lock.json", "failed to parse package-lock.json file: unexpected EOF"},
		},
		{
			name: "an rpmdb Syft could not read",
			unknowns: map[file.Coordinates][]string{
				file.NewCoordinates("/var/lib/rpm/rpmdb.sqlite", "sha256:layer"): {"rpm-db-cataloger: failed to read metadata: unexpected EOF"},
			},
			want: []string{"/var/lib/rpm/rpmdb.sqlite", "failed to read metadata"},
		},
		{
			name:     "a go.mod whose packages did not all load",
			unknowns: map[file.Coordinates][]string{goMod: {"go-module-file-cataloger: main.go:2:8: missing go.sum entry for module providing package github.com/aaa/bbb"}},
			pkgs:     []syftpkg.Package{goModule},
		},
		{
			name:     "a requirements.txt of unpinned requirements",
			unknowns: map[file.Coordinates][]string{file.NewCoordinates("/requirements.txt", ""): {`python-package-cataloger: unable to determine package version in requirements.txt line: "requests"`}},
		},
		{
			name:     "an empty yarn.lock",
			unknowns: map[file.Coordinates][]string{file.NewCoordinates("/yarn.lock", ""): {"javascript-lock-cataloger: unable to determine packages"}},
		},
		{
			name: "files that are not lockfiles, manifests or package databases",
			unknowns: map[file.Coordinates][]string{
				file.NewCoordinates("/usr/local/bin/tool", ""):  {"unknowns-labeler: no package identified in executable file"},
				file.NewCoordinates("/usr/local/bin/gh", ""):    {"go-module-binary-cataloger: unable to read golang buildinfo: not a Go executable"},
				file.NewCoordinates("/opt/app/lib/x.jar", ""):   {"java-archive-cataloger: no package identified in archive"},
				file.NewCoordinates("/opt/app/bundle.zip", ""):  {"archive not cataloged"},
				file.NewCoordinates("/opt/app/broken.dll", ""):  {"pe-binary-package-cataloger: unable to determine packages"},
				file.NewCoordinates("/usr/share/x.json", ""):    {"file-digest-cataloger: permission denied"},
				file.NewCoordinates("/opt/model.gguf", ""):      {"gguf-cataloger: invalid header"},
				file.NewCoordinates("/usr/lib/libssl.so.3", ""): {"elf-binary-package-cataloger: unable to parse package notes"},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: syftpkg.NewCollection(c.pkgs...), Unknowns: c.unknowns}}
			err := unreadFiles(s)
			if len(c.want) == 0 {
				if err != nil {
					t.Errorf("unreadFiles = %v, want no error", err)
				}
				return
			}
			if err == nil {
				t.Fatal("unreadFiles gave no error")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("unreadFiles = %q, want it to say %q", err, w)
				}
			}
		})
	}
}

// Cataloguing fails when Syft could not read a lockfile or a package
// database, whatever reads the directory, and goes on when a file only lists
// no package Syft can version.
func TestCatalogUnreadFiles(t *testing.T) {
	cataloguers := map[string]func(dir string) error{
		"CatalogDir": func(dir string) error {
			_, _, err := CatalogDir(context.Background(), dir, nil, "test")
			return err
		},
		"CatalogInput": func(dir string) error {
			_, _, err := CatalogInput(context.Background(), "dir:"+dir, "", "test", func(string) {})
			return err
		},
		"CatalogHost": func(dir string) error {
			_, err := CatalogHost(context.Background(), dir, nil, "test", func(string) {})
			return err
		},
	}
	cases := []struct {
		name  string
		files map[string]string
		skip  string   // the cataloguer that does not read these files
		want  []string // parts of the error; none for no error
	}{
		{
			name:  "a lockfile with merge conflict markers",
			files: map[string]string{"package-lock.json": "{\n<<<<<<< HEAD\n\"name\": \"a\"\n=======\n\"name\": \"b\"\n>>>>>>> main\n}\n"},
			skip:  "CatalogHost", // reads installed packages, not lockfiles
			want:  []string{"/package-lock.json", "failed to parse package-lock.json file"},
		},
		{
			name:  "an rpmdb that cannot be read",
			files: map[string]string{"var/lib/rpm/rpmdb.sqlite": "not a database"},
			want:  []string{"/var/lib/rpm/rpmdb.sqlite", "rpm-db-cataloger"},
		},
		{
			name:  "unpinned requirements",
			files: map[string]string{"requirements.txt": "requests\n"},
		},
	}
	for _, c := range cases {
		dir := t.TempDir()
		for name, content := range c.files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for cname, catalog := range cataloguers {
			if cname == c.skip {
				continue
			}
			t.Run(c.name+"/"+cname, func(t *testing.T) {
				err := catalog(dir)
				if len(c.want) == 0 {
					if err != nil {
						t.Errorf("got %v, want no error", err)
					}
					return
				}
				if err == nil {
					t.Fatal("got no error")
				}
				for _, w := range c.want {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("error %q does not say %q", err, w)
					}
				}
			})
		}
	}
}

// An SBOM file that Syft wrote without a lockfile it could not parse says so.
func TestSBOMUnreadFiles(t *testing.T) {
	lockfile := file.NewCoordinates("/app/package-lock.json", "")
	cases := []struct {
		name     string
		unknowns map[file.Coordinates][]string
		wantErr  bool
	}{
		{"complete", nil, false},
		{"a lockfile Syft could not parse", map[file.Coordinates][]string{lockfile: {"javascript-lock-cataloger: failed to parse package-lock.json file: unexpected EOF"}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			s := &SBOM{s: &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: syftpkg.NewCollection(), Unknowns: c.unknowns}}}
			if err := s.Write(&buf); err != nil {
				t.Fatal(err)
			}
			read, err := ReadSBOM(&buf)
			if err != nil {
				t.Fatal(err)
			}
			if err := read.UnreadFiles(); (err != nil) != c.wantErr {
				t.Errorf("UnreadFiles = %v, want an error: %v", err, c.wantErr)
			}
		})
	}
}
