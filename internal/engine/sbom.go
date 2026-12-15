package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/syftjson"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/javascript"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/stereoscopesource"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/jsnjack/vsec/internal/diagnostics"
	"github.com/jsnjack/vsec/internal/inventory"
)

// SBOM is a Syft SBOM: what one directory, image or file contains.
type SBOM struct {
	s          *sbom.SBOM
	changelogs map[string][]string   // CVE ids each RPM's changelog names, for every RPM
	thirdParty *inventory.ThirdParty // the RPMs the distribution did not build and what is inside them, when taken now
}

// Changelogs returns the CVE ids that each RPM's changelog names, for every
// RPM, when the SBOM was taken now; nil for a saved one or one read from a
// file.
func (s *SBOM) Changelogs() map[string][]string { return s.changelogs }

// sbomConfig is Syft's default configuration with Grype's choices, except that Go
// symbols are not captured: without them Grype keeps every Go advisory, and
// govulncheck decides whether the vulnerable code is present.
func sbomConfig(version string) *syft.CreateSBOMConfig {
	cfg := syft.DefaultCreateSBOMConfig().WithTool("vsec", version)
	cfg.Compliance.MissingVersion = cataloging.ComplianceActionDrop
	return cfg
}

// CatalogDir catalogues a directory. exclude holds Syft exclusion patterns, such as
// "./node_modules". The SBOM includes npm development dependencies; CatalogDir
// also returns the ones a lockfile lists only for development, which no build
// ships. A lockfile, manifest or package database that Syft could not read
// fails the catalogue (unreadFiles).
func CatalogDir(ctx context.Context, dir string, exclude []string, version string) (*SBOM, []inventory.ModuleRef, error) {
	cfg := syft.DefaultGetSourceConfig().WithSources("dir").WithExcludeConfig(source.ExcludeConfig{Paths: exclude}).
		WithAlias(source.Alias{Name: filepath.Base(dir)})
	src, err := openSource(ctx, dir, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("open directory %s: %w", dir, err)
	}
	defer src.close(ctx)
	sc := sbomConfig(version)
	sc.Packages.JavaScript.IncludeDevDependencies = true
	s, err := src.createSBOM(ctx, sc)
	if err == nil {
		err = unreadFiles(s)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("catalogue %s: %w", dir, err)
	}
	devOnly, err := npmDevOnly(ctx, src, s, version)
	if err != nil {
		return nil, nil, fmt.Errorf("catalogue %s: %w", dir, err)
	}
	return &SBOM{s: s}, devOnly, nil
}

// npmLockCataloger is the name Syft records on packages read from npm, yarn,
// pnpm, bun and deno lockfiles.
const npmLockCataloger = "javascript-lock-cataloger"

// npmDevOnly lists each lockfile entry of s that Syft drops when it leaves out
// development dependencies. Syft records no development flag on a package, so
// this runs its lockfile cataloguer again without them; the second run reuses
// the source's file index and reads only the lockfiles.
func npmDevOnly(ctx context.Context, src *syftSource, s *sbom.SBOM, version string) ([]inventory.ModuleRef, error) {
	refs := npmRefs(s)
	if len(refs) == 0 {
		return nil, nil
	}
	cfg := sbomConfig(version).WithoutFiles().WithoutCatalogers()
	js := cfg.Packages.JavaScript
	js.IncludeDevDependencies = false
	cfg = cfg.WithCatalogers(pkgcataloging.NewCatalogerReference(javascript.NewLockCataloger(js), []string{pkgcataloging.DirectoryTag}))
	prod, err := src.createSBOM(ctx, cfg)
	if err != nil {
		return nil, err
	}
	shipped := map[inventory.ModuleRef]bool{}
	for _, r := range npmRefs(prod) {
		shipped[r] = true
	}
	var out []inventory.ModuleRef
	for _, r := range refs {
		if !shipped[r] && !yarnBelowRoot(r.File) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		return a.Version < b.Version
	})
	return out, nil
}

// yarnBelowRoot reports a yarn.lock in a subdirectory. Syft tells its development
// dependencies from the package.json at the root of the scan, not the one beside
// the lockfile, so its split is wrong there; all its entries count as shipped.
func yarnBelowRoot(file string) bool {
	return path.Base(file) == "yarn.lock" && path.Dir(file) != "/"
}

// npmRefs names every lockfile entry of s: one per package and lockfile.
func npmRefs(s *sbom.SBOM) []inventory.ModuleRef {
	var out []inventory.ModuleRef
	for _, p := range s.Artifacts.Packages.Sorted(syftpkg.NpmPkg) {
		if p.FoundBy != npmLockCataloger {
			continue
		}
		for _, loc := range p.Locations.ToSlice() {
			out = append(out, inventory.ModuleRef{File: loc.RealPath, Ecosystem: inventory.NPM, Module: p.Name, Version: p.Version})
		}
	}
	return out
}

// CatalogInput catalogues anything Syft accepts: a file, an image archive, or a
// prefixed local image such as podman:name. Go binaries it lists are copied into
// binDir.
func CatalogInput(ctx context.Context, input, binDir, version string, status func(string)) (*SBOM, []GoBinary, error) {
	status("reading")
	cfg := syft.DefaultGetSourceConfig()
	location := input
	if scheme, rest, ok := strings.Cut(input, ":"); ok {
		if sources, known := inputSources[scheme]; known {
			cfg = cfg.WithSources(sources...)
			location = rest
		}
	}
	src, err := openSource(ctx, location, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", input, err)
	}
	defer src.close(ctx)
	return catalogSource(ctx, src, input, binDir, version, status)
}

// inputSources maps a target prefix to the Syft source that reads it. The scan
// package saves podman: and docker: images to an archive first, so they need no
// daemon socket.
var inputSources = map[string][]string{
	"file":           {"file"},
	"dir":            {"dir"},
	"podman":         {"podman"},
	"docker":         {"docker"},
	"containerd":     {"containerd"},
	"docker-archive": {"docker-archive"},
	"oci-archive":    {"oci-archive"},
	"oci-dir":        {"oci-dir"},
	"singularity":    {"singularity"},
}

// GoBinary is a Go executable copied out of an image for govulncheck.
type GoBinary struct {
	Path string // path inside the image
	File string // the copy on disk
}

// CatalogImage catalogues an image read from a registry and copies every Go
// binary it lists into binDir. ref is recorded in the SBOM; status receives the
// current step.
func CatalogImage(ctx context.Context, img v1.Image, ref, digest, binDir, version string, status func(string)) (*SBOM, []GoBinary, error) {
	src, cleanup, err := openImage(ctx, img, ref, digest, status)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	defer src.close(ctx)
	return catalogSource(ctx, src, ref, binDir, version, status)
}

// openImage reads an image's layers into a Syft source. The caller closes
// the source and then calls cleanup, which removes the unpacked layers.
func openImage(ctx context.Context, img v1.Image, ref, digest string, status func(string)) (*syftSource, func(), error) {
	repoDigest, err := repoDigestOf(ref, digest)
	if err != nil {
		return nil, nil, err
	}
	tmp := file.NewTempDirGenerator("vsec")
	cleanup := func() {
		if err := tmp.Cleanup(); err != nil {
			traceErr("remove image temporary files", err)
		}
	}
	contentDir, err := tmp.NewDirectory("image")
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("create image directory: %w", err)
	}
	simg := image.New(img, tmp, contentDir, image.WithTags(ref), image.WithRepoDigests(repoDigest), image.WithManifestDigest(digest))
	status("reading layers")
	if err := simg.Read(ctx); err != nil {
		err = errors.Join(fmt.Errorf("read image %s: %w", ref, err), simg.Cleanup())
		cleanup()
		return nil, nil, err
	}
	return &syftSource{Source: stereoscopesource.New(simg, stereoscopesource.ImageConfig{Reference: ref})}, cleanup, nil
}

// repoDigestOf writes an image's repository digest, such as
// quay.io/org/app@sha256:…, from the reference it was read by, whether that
// names a tag or a digest. The repository is named as registry.Image.Repo
// names it.
func repoDigestOf(ref, digest string) (string, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return "", fmt.Errorf("parse image reference %q: %w", ref, err)
	}
	return r.Context().Name() + "@" + digest, nil
}

// catalogSource catalogues src and copies the Go binaries it lists into binDir.
// A lockfile, manifest or package database that Syft could not read fails the
// catalogue (unreadFiles).
func catalogSource(ctx context.Context, src *syftSource, name, binDir, version string, status func(string)) (*SBOM, []GoBinary, error) {
	status("cataloguing")
	s, err := src.createSBOM(ctx, sbomConfig(version))
	if err == nil {
		err = unreadFiles(s)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("catalogue %s: %w", name, err)
	}
	out := &SBOM{s: s}
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		return nil, nil, fmt.Errorf("open files of %s: %w", name, err)
	}
	if out.changelogs, err = rpmChangelogs(ctx, s, resolverOpener(resolver)); err != nil {
		return nil, nil, fmt.Errorf("catalogue %s: %w", name, err)
	}
	if out.thirdParty, err = identifyThirdParty(ctx, s, resolver, nil); err != nil {
		return nil, nil, fmt.Errorf("catalogue %s: %w", name, err)
	}
	paths := out.GoBinaries()
	if len(paths) == 0 || binDir == "" {
		return out, nil, nil
	}
	status("copying Go binaries")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create Go binary directory: %w", err)
	}
	var bins []GoBinary
	for i, p := range paths {
		locs, err := resolver.FilesByPath(p)
		if err != nil || len(locs) == 0 {
			return nil, nil, fmt.Errorf("find %s in %s: %w", p, name, errors.Join(err, errMissing(len(locs))))
		}
		rc, err := resolver.FileContentsByLocation(locs[0])
		if err != nil {
			return nil, nil, fmt.Errorf("read %s in %s: %w", p, name, err)
		}
		dst := filepath.Join(binDir, fmt.Sprintf("%02d-%s", i, path.Base(p)))
		if err := writeFile(dst, rc); err != nil {
			return nil, nil, err
		}
		bins = append(bins, GoBinary{Path: p, File: dst})
	}
	return out, bins, nil
}

func errMissing(n int) error {
	if n == 0 {
		return errors.New("no such file")
	}
	return nil
}

func writeFile(dst string, rc io.ReadCloser) error {
	defer closeLogged(rc)
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	if _, err := io.Copy(f, rc); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", dst, err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return nil
}

// ReadSBOM reads an SBOM in any format Syft knows: Syft JSON, CycloneDX or SPDX.
func ReadSBOM(r io.Reader) (*SBOM, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read SBOM: %w", err)
	}
	s, _, _, err := format.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decode SBOM: %w", err)
	}
	if s == nil {
		return nil, errors.New("decode SBOM: unknown format")
	}
	return &SBOM{s: s}, nil
}

// IsSBOM reports whether data looks like an SBOM Syft can read.
func IsSBOM(data []byte) bool {
	for _, dec := range format.Decoders() {
		if id, _ := dec.Identify(bytes.NewReader(data)); id != "" {
			return true
		}
	}
	return false
}

// Write writes the SBOM in Syft's JSON format, which keeps everything Grype needs.
func (s *SBOM) Write(w io.Writer) error {
	enc := syftjson.NewFormatEncoder()
	if err := enc.Encode(w, *s.s); err != nil {
		return fmt.Errorf("encode SBOM: %w", err)
	}
	return nil
}

// Distro returns the operating system the SBOM records, if any.
func (s *SBOM) Distro() inventory.Distro {
	d := s.s.Artifacts.LinuxDistribution
	if d == nil {
		return inventory.Distro{}
	}
	return inventory.Distro{ID: d.ID, Version: d.VersionID}
}

// IsImage reports whether the SBOM describes a container image, such as an
// image archive or a local Podman image, rather than a file or a directory.
func (s *SBOM) IsImage() bool {
	switch s.s.Source.Metadata.(type) {
	case source.ImageMetadata, *source.ImageMetadata:
		return true
	}
	return false
}

// PackageCount returns the number of packages.
func (s *SBOM) PackageCount() int { return s.s.Artifacts.Packages.PackageCount() }

// GoBinaries lists the paths of Go executables, from the Go binary cataloger.
func (s *SBOM) GoBinaries() []string {
	set := map[string]bool{}
	for p := range s.s.Artifacts.Packages.Enumerate(syftpkg.GoModulePkg) {
		if _, ok := p.Metadata.(syftpkg.GolangBinaryBuildinfoEntry); !ok {
			continue
		}
		for _, loc := range p.Locations.ToSlice() {
			set[loc.RealPath] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// rpmOwner is the RPM that owns a language package's files; an RPM owns
// none.
func rpmOwner(owner string, t syftpkg.Type) string {
	if t == syftpkg.RpmPkg {
		return ""
	}
	return owner
}

// Packages converts the SBOM into vsec's package list.
func (s *SBOM) Packages() []inventory.Package {
	owned, needs := rpmOwners(s.s), needsOf(s.s)
	var out []inventory.Package
	for _, p := range s.s.Artifacts.Packages.Sorted() {
		ip := inventory.Package{
			Ecosystem: ecosystem(p),
			Name:      p.Name,
			Version:   p.Version,
			PURL:      p.PURL,
			RPM:       rpmOwner(owned[p.ID()], p.Type),
			Shipped:   true,
			NeededBy:  needs[p.ID()],
		}
		for _, loc := range p.Locations.ToSlice() {
			ip.Paths = append(ip.Paths, loc.RealPath)
		}
		sort.Strings(ip.Paths)
		if m, ok := p.Metadata.(syftpkg.RpmDBEntry); ok {
			ip.Version = m.Version + "-" + m.Release
			ip.Epoch = m.Epoch
			ip.Arch = m.Arch
			ip.SourceRPM = m.SourceRpm
		}
		out = append(out, ip)
	}
	return out
}

func ecosystem(p syftpkg.Package) string {
	return ecosystemOf(p.Type, p.Name)
}

// ecosystems names Syft's package types as vsec does.
var ecosystems = map[syftpkg.Type]string{
	syftpkg.RpmPkg:                  inventory.RPM,
	syftpkg.PythonPkg:               inventory.Python,
	syftpkg.NpmPkg:                  inventory.NPM,
	syftpkg.GoModulePkg:             inventory.Go,
	syftpkg.RustPkg:                 inventory.Rust,
	syftpkg.GemPkg:                  inventory.Ruby,
	syftpkg.PhpComposerPkg:          inventory.PHP,
	syftpkg.PhpPearPkg:              inventory.PHP,
	syftpkg.PhpPeclPkg:              inventory.PHP, //nolint:staticcheck // still reported by Syft 1.x
	syftpkg.JavaPkg:                 inventory.Java,
	syftpkg.JenkinsPluginPkg:        inventory.Java,
	syftpkg.DotnetPkg:               inventory.DotNet,
	syftpkg.DartPubPkg:              inventory.Dart,
	syftpkg.SwiftPkg:                inventory.Swift,
	syftpkg.CocoapodsPkg:            inventory.Swift,
	syftpkg.HexPkg:                  inventory.Elixir,
	syftpkg.GithubActionPkg:         inventory.Actions,
	syftpkg.GithubActionWorkflowPkg: inventory.Actions,
	syftpkg.BinaryPkg:               inventory.Binary,
}

// IsEcosystem reports whether a finding can have the ecosystem e: one of
// vsec's names, or a Syft package type vsec does not rename, such as terraform.
func IsEcosystem(e string) bool {
	if e == inventory.GoStdlib || e == inventory.Other {
		return true
	}
	for _, t := range syftpkg.AllPkgs {
		if ecosystemOf(t, "") == e {
			return true
		}
	}
	return false
}

// ecosystemOf names a package's ecosystem; a type vsec does not name keeps
// Syft's name.
func ecosystemOf(t syftpkg.Type, name string) string {
	if t == syftpkg.GoModulePkg && name == "stdlib" {
		return inventory.GoStdlib
	}
	if e, ok := ecosystems[t]; ok {
		return e
	}
	if t == "" || t == syftpkg.UnknownPkg {
		return inventory.Other
	}
	return string(t)
}

func closeLogged(c io.Closer) {
	if err := c.Close(); err != nil {
		traceErr("close", err)
	}
}

func traceErr(msg string, err error) {
	slog.Log(context.Background(), diagnostics.TraceLevel, msg, "error", err)
}
