package scan

import (
	"context"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"
)

// The Scanned section lists one row per file that packages were found in:
// a package database once, not the file lists and copyright files beside it, each Go binary with its standard library, each npm
// package.json under its node_modules, and each Python package by its
// metadata directory, not by each file in it. A Go binary an RPM owns is
// still checked by govulncheck; the other files of one RPM share a line that
// names it, and still count as files.
func TestPackageFiles(t *testing.T) {
	pkgs := []inventory.Package{
		{Ecosystem: inventory.RPM, Name: "bash", Shipped: true, Paths: []string{"/var/lib/rpm/rpmdb.sqlite"}},
		{Ecosystem: inventory.RPM, Name: "curl", Shipped: true, Paths: []string{"/var/lib/rpm/rpmdb.sqlite"}},
		{Ecosystem: inventory.Go, Name: "golang.org/x/net", Shipped: true, RPM: "podman", Paths: []string{"usr/bin/podman"}},
		{Ecosystem: inventory.GoStdlib, Name: "stdlib", Shipped: true, RPM: "podman", Paths: []string{"usr/bin/podman"}},
		{Ecosystem: inventory.NPM, Name: "npm", Shipped: true, RPM: "nodejs22-npm", Paths: []string{"/usr/lib/node_modules_22/npm/package.json"}},
		{Ecosystem: inventory.NPM, Name: "pacote", Shipped: true, RPM: "nodejs22-npm", Paths: []string{"/usr/lib/node_modules_22/npm/node_modules/pacote/package.json"}},
		{Ecosystem: inventory.NPM, Name: "@img/colour", Shipped: true, Paths: []string{"/usr/lib/app/node_modules/@img/colour/package.json"}},
		{Ecosystem: inventory.Python, Name: "Mako", Shipped: true, RPM: "python3-mako", Paths: []string{
			"/usr/lib/python3.15/site-packages/Mako-1.2.3-py3.15.egg-info/PKG-INFO",
			"/usr/lib/python3.15/site-packages/Mako-1.2.3-py3.15.egg-info/top_level.txt",
		}},
		{Ecosystem: inventory.Python, Name: "requests", Shipped: true, Paths: []string{"/opt/venv/lib/python3.15/site-packages/requests-2.31.0.dist-info/METADATA"}},
		{Ecosystem: "linux-kernel", Name: "linux", Shipped: true},
		{Ecosystem: "deb", Name: "zlib1g", Shipped: true, Paths: []string{
			"/usr/share/doc/zlib1g/copyright", "/var/lib/dpkg/info/zlib1g:amd64.md5sums", "/var/lib/dpkg/status",
		}},
		{Ecosystem: "deb", Name: "tzdata", Shipped: true, Paths: []string{"/var/lib/dpkg/status.d/tzdata"}},
	}
	got := packageFiles("cm", inventory.KindHost, pkgs, nil)
	want := []report.File{
		{Location: "cm", Ecosystem: "deb", Path: "/var/lib/dpkg/status", Dir: "/var/lib/dpkg", Packages: 1},
		{Location: "cm", Ecosystem: "deb", Path: "/var/lib/dpkg/status.d/tzdata", Dir: "/var/lib/dpkg/status.d", Packages: 1},
		{Location: "cm", Ecosystem: "go", Path: "/usr/bin/podman", Dir: "/usr/bin", Packages: 2,
			Note: "belongs to the RPM podman: only govulncheck checks it"},
		{Location: "cm", Ecosystem: "linux-kernel", Path: "no file recorded", Packages: 1},
		{Location: "cm", Ecosystem: "npm", Path: "/usr/lib/app/node_modules/@img/colour/package.json", Dir: "/usr/lib/app/node_modules", Packages: 1},
		{Location: "cm", Ecosystem: "npm", Path: "/usr/lib/node_modules_22/npm/", Dir: "/usr/lib/node_modules_22", Packages: 2, Files: 2,
			Note: "2 files of the RPM nodejs22-npm: only the RPM is checked"},
		{Location: "cm", Ecosystem: "python", Path: "/opt/venv/lib/python3.15/site-packages/requests-2.31.0.dist-info", Dir: "/opt/venv/lib/python3.15/site-packages", Packages: 1},
		{Location: "cm", Ecosystem: "python", Path: "/usr/lib/python3.15/site-packages/Mako-1.2.3-py3.15.egg-info", Dir: "/usr/lib/python3.15/site-packages", Packages: 1,
			Note: "belongs to the RPM python3-mako: only the RPM is checked"},
		{Location: "cm", Ecosystem: "rpm", Path: "/var/lib/rpm/rpmdb.sqlite", Dir: "/var/lib/rpm", Packages: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("packageFiles:\n got %+v\nwant %+v", got, want)
	}
	for _, e := range report.EcosystemTotals(got) {
		if e.Ecosystem == "npm" && (e.Files != 3 || e.Packages != 3) {
			t.Errorf("npm totals: %d files, %d packages; want the RPM's line counted as its 2 files", e.Files, e.Packages)
		}
	}
}

// A source inventory's files are named relative to the repository, and the
// packages a file holds only for development are counted apart.
func TestPackageFilesSource(t *testing.T) {
	pkgs := []inventory.Package{
		{Ecosystem: inventory.NPM, Name: "left-pad", Shipped: true, Paths: []string{"/package-lock.json"}},
		{Ecosystem: inventory.NPM, Name: "glob", Paths: []string{"/package-lock.json"}},
		{Ecosystem: inventory.Go, Name: "golang.org/x/text", Shipped: true, Paths: []string{"/backend/go.mod"}},
	}
	got := packageFiles("source", inventory.KindSource, pkgs, nil)
	want := []report.File{
		{Location: "source", Ecosystem: "go", Path: "backend/go.mod", Dir: "backend", Packages: 1},
		{Location: "source", Ecosystem: "npm", Path: "package-lock.json", Packages: 2, Note: "1 for development or tests only, not shipped"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("packageFiles:\n got %+v\nwant %+v", got, want)
	}
}

// Skipped paths are shown as paths, not Syft patterns: absolute under /,
// unescaped, without the .git directories no scan reads.
func TestShownPaths(t *testing.T) {
	got := shownPaths("/", []string{"./home", "./var/cache", `./mnt/my\[share\]`})
	if want := []string{"/home", "/var/cache", "/mnt/my[share]"}; !reflect.DeepEqual(got, want) {
		t.Errorf("host: got %q, want %q", got, want)
	}
	got = shownPaths("/src/app", []string{"./.git", "./bin", "./tools/.git", "**/node_modules", "./.claude/worktrees/x"})
	if want := []string{"bin", "node_modules anywhere", ".claude/worktrees/x"}; !reflect.DeepEqual(got, want) {
		t.Errorf("directory: got %q, want %q", got, want)
	}
}

// A saved release's report reads what each saved inventory scanned back from
// the archive: the place it read and the files its packages are in.
func TestReleaseScanned(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "shop.cdx.json")
	writeFile(t, path, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
		`{"type":"library","bom-ref":"a","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"},`+
		`{"type":"library","bom-ref":"b","name":"chalk","version":"5.3.0","purl":"pkg:npm/chalk@5.3.0"}]}`)
	st, err := store.Open(ctx, filepath.Join(dir, "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	env := &Env{Config: &config.Config{}, Archive: inventory.NewArchive(filepath.Join(dir, "archive")), Store: st, Display: display.New(io.Discard)}
	m, err := artifactPart(ctx, env, target.Target{Kind: target.SBOM, Input: path})
	if err != nil {
		t.Fatal(err)
	}
	s, err := ReleaseScannedOf(ctx, env.Archive, &store.Release{Inventories: map[string]string{"shop.cdx.json": m.ID}})
	if err != nil {
		t.Fatal(err)
	}
	roots, files := s.Roots, s.Files
	if len(s.Packages) != 2 || s.Packages[0].Location != "shop.cdx.json" || s.Packages[0].Ecosystem != inventory.NPM {
		t.Errorf("packages %+v, want the 2 npm packages of shop.cdx.json", s.Packages)
	}
	// The report says the SBOM came from the archive, when it was saved, and
	// under which key and in which directory.
	want := []report.Root{{Location: "shop.cdx.json", Kind: inventory.KindArtifact, Read: path,
		SBOM: report.SBOMArchive, Saved: m.Created.UTC().Format(time.DateOnly), Key: m.ID, Archive: m.Dir}}
	if !reflect.DeepEqual(roots, want) {
		t.Errorf("roots %+v, want %+v", roots, want)
	}
	if got := roots[0].SBOMText(); got != "SBOM from the archive, saved "+want[0].Saved {
		t.Errorf("SBOMText = %q", got)
	}
	n := 0
	for _, f := range files {
		if f.Location != "shop.cdx.json" || f.Ecosystem != inventory.NPM {
			t.Errorf("file %+v, want an npm file of shop.cdx.json", f)
		}
		n += f.Packages
	}
	if n != 2 {
		t.Errorf("files %+v hold %d packages, want 2", files, n)
	}
	if _, err := ReleaseScannedOf(ctx, env.Archive, &store.Release{Inventories: map[string]string{"web": "image:sha256:" + strings.Repeat("0", 64)}}); err == nil {
		t.Error("an inventory missing from the archive is no error")
	}
	// A release names its parts itself: the manifest keeps the name of the
	// scan that saved the inventory, which another release may not share.
	s, err = ReleaseScannedOf(ctx, env.Archive, &store.Release{Inventories: map[string]string{"shop": m.ID}})
	if err != nil {
		t.Fatal(err)
	}
	roots, files = s.Roots, s.Files
	if len(roots) != 1 || roots[0].Location != "shop" || roots[0].Key != m.ID {
		t.Errorf("roots %+v, want %s under shop", roots, m.ID)
	}
	for _, f := range files {
		if f.Location != "shop" {
			t.Errorf("file %+v, want it under shop", f)
		}
	}
}

// The files of a third-party RPM are checked like any other: no
// distribution's data names the RPM to stand for them.
func TestPackageFilesThirdParty(t *testing.T) {
	pkgs := []inventory.Package{
		{Ecosystem: inventory.Go, Name: "golang.org/x/net", Version: "v0.30.0", Paths: []string{"/usr/bin/app"}, RPM: "app"},
		{Ecosystem: inventory.Python, Name: "requests", Version: "2.32.0", Paths: []string{"/usr/lib/python3.14/site-packages/requests-2.32.0.dist-info/METADATA"}, RPM: "python3-requests"},
	}
	got := packageFiles("web", inventory.KindImage, pkgs, []report.ThirdPartyRPM{{Name: "app"}})
	notes := map[string]string{}
	for _, f := range got {
		notes[f.Path] = f.Note
	}
	if n := notes["/usr/bin/app"]; n != "belongs to the RPM app: checked like any other, because no distribution's data covers it" {
		t.Errorf("third-party RPM's file: %q", n)
	}
	if n := notes["/usr/lib/python3.14/site-packages/requests-2.32.0.dist-info"]; n != "belongs to the RPM python3-requests: only the RPM is checked" {
		t.Errorf("distribution RPM's file: %q", n)
	}
}

// The Packages section names each package's files as the Scanned section
// does, writes an RPM's epoch as findings do and marks what is not shipped.
func TestInstalledOf(t *testing.T) {
	one := 1
	pkgs := []inventory.Package{
		{Ecosystem: inventory.RPM, Name: "openssl-libs", Version: "3.5.9-1.fc44", Epoch: &one, Shipped: true,
			Paths: []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib64/libssl.so.3"}},
		{Ecosystem: inventory.Python, Name: "requests", Version: "2.32.3", Shipped: true, RPM: "python3-requests",
			Paths: []string{"/usr/lib/python3.14/site-packages/requests-2.32.3.dist-info/METADATA"}},
		{Ecosystem: inventory.NPM, Name: "jest", Version: "29.0.0", Paths: []string{"web/package-lock.json"}},
	}
	got := installedOf("web", inventory.KindImage, pkgs)
	want := []report.Installed{
		{Location: "web", Ecosystem: inventory.RPM, Name: "openssl-libs", Version: "1:3.5.9-1.fc44", Files: []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite"}},
		{Location: "web", Ecosystem: inventory.Python, Name: "requests", Version: "2.32.3", RPM: "python3-requests",
			Files: []string{"/usr/lib/python3.14/site-packages/requests-2.32.3.dist-info"}},
		{Location: "web", Ecosystem: inventory.NPM, Name: "jest", Version: "29.0.0", Files: []string{"/web/package-lock.json"}, Dev: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("installedOf image\n%+v\nwant\n%+v", got, want)
	}
	if src := installedOf("source", inventory.KindSource, pkgs[2:]); src[0].Files[0] != "web/package-lock.json" {
		t.Errorf("a source inventory's file %q, want it relative to the repository", src[0].Files[0])
	}
}
