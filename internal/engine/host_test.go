package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

func hostPkg(name string, t syftpkg.Type, foundBy, path string, meta any) syftpkg.Package {
	p := syftpkg.Package{Name: name, Version: "1", Type: t, FoundBy: foundBy, Locations: file.NewLocationSet(file.NewLocation(path)), Metadata: meta}
	p.SetID()
	return p
}

// A host's SBOM keeps one package per thing installed: the RPM, not again the
// ELF note or the classifier match in a file the RPM owns. The RPM file lists
// that tell are dropped afterwards, with the relationships to files.
func TestSlimHost(t *testing.T) {
	bash := hostPkg("bash", syftpkg.RpmPkg, "rpm-db-cataloger", "usr/lib/sysimage/rpm/rpmdb.sqlite",
		syftpkg.RpmDBEntry{Name: "bash", Files: []syftpkg.RpmFileRecord{{Path: "/usr/bin/bash"}, {Path: "/lib/modules/7.3.6/vmlinuz"}}})
	elfNote := hostPkg("bash", syftpkg.RpmPkg, "elf-binary-package-cataloger", "usr/bin/bash", nil)
	vmlinuz := hostPkg("linux-kernel", syftpkg.LinuxKernelPkg, "linux-kernel-cataloger", "usr/lib/modules/7.3.6/vmlinuz", nil)
	rescue := hostPkg("linux-kernel", syftpkg.LinuxKernelPkg, "linux-kernel-cataloger", "boot/vmlinuz-0-rescue", nil)
	python := hostPkg("python", syftpkg.BinaryPkg, "binary-classifier-cataloger", "usr/local/bin/python3.12", nil)
	gh := hostPkg("github.com/cli/cli/v2", syftpkg.GoModulePkg, "go-module-binary-cataloger", "usr/local/bin/gh", syftpkg.GolangBinaryBuildinfoEntry{})
	s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: syftpkg.NewCollection(bash, elfNote, vmlinuz, rescue, python, gh)}}
	s.Relationships = []artifact.Relationship{
		{From: bash, To: file.NewCoordinates("/usr/bin/bash", ""), Type: artifact.ContainsRelationship},
		{From: bash, To: elfNote, Type: artifact.OwnershipByFileOverlapRelationship},
		{From: python, To: gh, Type: artifact.DependencyOfRelationship},
	}

	// /lib links to usr/lib, as on Fedora.
	usrmerge := func(p string) string {
		if rest, ok := strings.CutPrefix(p, "/lib/"); ok {
			return "/usr/lib/" + rest
		}
		return p
	}
	owned, dropped, kernels := slimHost(s, usrmerge)

	if !owned["/usr/bin/bash"] || !owned["/usr/lib/modules/7.3.6/vmlinuz"] || owned["/usr/local/bin/gh"] {
		t.Errorf("owned files %v", owned)
	}
	if dropped != 2 {
		t.Errorf("dropped %d packages, want the ELF note and the RPM's vmlinuz", dropped)
	}
	var left []string
	for p := range s.Artifacts.Packages.Enumerate() {
		left = append(left, p.FoundBy+" "+p.Name)
	}
	slices.Sort(left)
	if got := strings.Join(left, ", "); got != "binary-classifier-cataloger python, go-module-binary-cataloger github.com/cli/cli/v2, linux-kernel-cataloger linux-kernel, rpm-db-cataloger bash" {
		t.Errorf("packages left: %s", got)
	}
	if got := s.Artifacts.Packages.Package(bash.ID()); got == nil || len(got.Metadata.(syftpkg.RpmDBEntry).Files) != 0 {
		t.Errorf("bash after slimming: %+v, want the same ID without its file list", got)
	}
	if len(kernels) != 1 || kernels[0] != "/boot/vmlinuz-0-rescue (1)" {
		t.Errorf("kernels no RPM owns: %v", kernels)
	}
	if len(s.Relationships) != 1 || s.Relationships[0].Type != artifact.DependencyOfRelationship {
		t.Errorf("relationships left: %+v, want only the one between kept packages", s.Relationships)
	}
	if got := (&SBOM{s: s}).GoBinaries(); len(got) != 1 || hostPath(got[0]) != "/usr/local/bin/gh" {
		t.Errorf("Go binaries %v", got)
	}
}

// RPM paths through a symlinked directory resolve to the paths Syft reports.
func TestRealDirs(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "usr/lib/modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	real := realDirs(root)
	for in, want := range map[string]string{
		"/lib/modules/vmlinuz":     "/usr/lib/modules/vmlinuz",
		"/usr/lib/modules/vmlinuz": "/usr/lib/modules/vmlinuz",
		"/gone/file":               "/gone/file",
	} {
		if got := real(in); got != want {
			t.Errorf("real(%q) = %q, want %q", in, got, want)
		}
	}
}
