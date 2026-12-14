package engine

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// Host is what a scan of the running system read.
type Host struct {
	SBOM       *SBOM
	GoBinaries []string // Go executables, as absolute paths on the host
	Unpackaged []string // the Go executables no RPM owns, which dnf does not update
	Duplicates int      // packages dropped because an RPM owns all their files
	Kernels    []string // kernel images no RPM owns, as "path (version)"
}

// duplicateCatalogers find packages in files that an RPM may own: Fedora's
// package notes in ELF files name the RPM again, and the binary classifiers
// recognise interpreters such as python3 that an RPM installed.
var duplicateCatalogers = []string{"elf-binary-package-cataloger", "binary-classifier-cataloger", "java-jvm-cataloger", "linux-kernel-cataloger"}

// CatalogHost catalogues the system whose root is root, normally /. It uses
// the catalogers Syft runs for images, which read installed packages rather
// than lockfiles, and skips the paths in exclude (Syft patterns such as
// ./home). Syft's own check for binaries that an RPM owns re-hashes every
// file relationship for each package it drops, which took 40% of an 8-minute
// scan of a workstation, and its kernel module cataloguer decompresses every
// module; both are off, and slimHost drops the duplicates in one pass. A
// package database or manifest that Syft could not read fails the catalogue
// (unreadFiles).
func CatalogHost(ctx context.Context, root string, exclude []string, version string, status func(string)) (*Host, error) {
	status("cataloguing")
	cfg := syft.DefaultGetSourceConfig().WithSources("dir").WithExcludeConfig(source.ExcludeConfig{Paths: exclude})
	src, err := openSource(ctx, root, cfg)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", root, err)
	}
	defer src.close(ctx)
	sc := sbomConfig(version).WithoutFiles().
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults(pkgcataloging.ImageTag))
	sc.Relationships.ExcludeBinaryPackagesWithFileOwnershipOverlap = false
	sc.Packages.LinuxKernel.CatalogModules = false
	s, err := src.createSBOM(ctx, sc)
	if err == nil {
		err = unreadFiles(s)
	}
	if err != nil {
		return nil, fmt.Errorf("catalogue %s: %w", root, err)
	}
	h := &Host{SBOM: &SBOM{s: s}}
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		return nil, fmt.Errorf("open files of %s: %w", root, err)
	}
	if h.SBOM.changelogs, err = rpmChangelogs(ctx, s, resolverOpener(resolver)); err != nil {
		return nil, fmt.Errorf("catalogue %s: %w", root, err)
	}
	// The classifiers' packages are still in the SBOM here: slimHost drops
	// those an RPM owns.
	if h.SBOM.thirdParty, err = identifyThirdParty(ctx, s, resolver, foundBy(s, "binary-classifier-cataloger")); err != nil {
		return nil, fmt.Errorf("catalogue %s: %w", root, err)
	}
	var owned map[string]bool
	owned, h.Duplicates, h.Kernels = slimHost(s, realDirs(root))
	for _, p := range h.SBOM.GoBinaries() {
		h.GoBinaries = append(h.GoBinaries, filepath.Join(root, hostPath(p)))
		if !owned[hostPath(p)] {
			h.Unpackaged = append(h.Unpackaged, filepath.Join(root, hostPath(p)))
		}
	}
	return h, nil
}

// foundBy returns the packages of s that cataloger found.
func foundBy(s *sbom.SBOM, cataloger string) []syftpkg.Package {
	out := []syftpkg.Package{}
	for _, p := range s.Artifacts.Packages.Sorted() {
		if p.FoundBy == cataloger {
			out = append(out, p)
		}
	}
	return out
}

// hostPath writes a path Syft found under / as an absolute path: Syft gives
// usr/bin/podman for /usr/bin/podman.
func hostPath(p string) string {
	return "/" + strings.TrimPrefix(p, "/")
}

// realDirs returns a function that writes an absolute path on the host at
// root with its directory's symlinks resolved, as Syft gives paths: an RPM
// lists /lib/modules/7.3.6-300.fc45.x86_64/vmlinuz, which Syft finds at
// /usr/lib/modules/…, because /lib links to usr/lib. Each directory is
// resolved once.
func realDirs(root string) func(string) string {
	dirs := map[string]string{}
	return func(p string) string {
		dir, base := path.Split(p)
		real, ok := dirs[dir]
		if !ok {
			real = dir
			if r, err := filepath.EvalSymlinks(filepath.Join(root, dir)); err == nil {
				if rel, err := filepath.Rel(root, r); err == nil && !strings.HasPrefix(rel, "..") {
					real = hostPath(filepath.ToSlash(rel))
				}
			}
			dirs[dir] = real
		}
		return path.Join(real, base)
	}
}

// slimHost drops the packages an RPM owns all of whose files, and the RPM
// file lists that tell, which make up most of a host's SBOM and which no
// matcher reads. real resolves the symlinks in the directory of an RPM's file,
// so that its paths compare with Syft's. It returns the files RPMs own, how
// many packages it dropped and the kernel images no RPM owns.
func slimHost(s *sbom.SBOM, real func(string) string) (map[string]bool, int, []string) {
	owned := map[string]bool{}
	var rpms []syftpkg.Package
	for p := range s.Artifacts.Packages.Enumerate(syftpkg.RpmPkg) {
		m, ok := p.Metadata.(syftpkg.RpmDBEntry)
		if !ok {
			continue
		}
		for _, f := range m.Files {
			owned[real(hostPath(f.Path))] = true
		}
		rpms = append(rpms, p)
	}
	drop := map[artifact.ID]bool{}
	var kernels []string
	for p := range s.Artifacts.Packages.Enumerate() {
		if !slices.Contains(duplicateCatalogers, p.FoundBy) {
			continue
		}
		locs := p.Locations.ToSlice()
		all := len(locs) > 0
		for _, l := range locs {
			all = all && owned[hostPath(l.RealPath)]
		}
		switch {
		case all:
			drop[p.ID()] = true
		case p.Type == syftpkg.LinuxKernelPkg && len(locs) > 0:
			kernels = append(kernels, fmt.Sprintf("%s (%s)", hostPath(locs[0].RealPath), p.Version))
		}
	}
	for id := range drop {
		s.Artifacts.Packages.Delete(id)
	}
	// Add keeps a package's ID, so relationships to it stay valid.
	for _, p := range rpms {
		m := p.Metadata.(syftpkg.RpmDBEntry)
		m.Files = nil
		p.Metadata = m
		s.Artifacts.Packages.Delete(p.ID())
		s.Artifacts.Packages.Add(p)
	}
	s.Relationships = slices.DeleteFunc(s.Relationships, func(r artifact.Relationship) bool {
		if _, toFile := r.To.(file.Coordinates); toFile {
			return true
		}
		return drop[r.From.ID()] || drop[r.To.ID()]
	})
	slices.Sort(kernels)
	return owned, len(drop), kernels
}
