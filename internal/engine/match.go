package engine

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/golang"
	"github.com/anchore/grype/grype/matcher/rpm"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"

	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/inventory"
)

// matchers are Grype's default matchers with the Grype CLI's default settings.
func matchers() []match.Matcher {
	return matcher.NewDefaultMatchers(matcher.Config{
		Golang: golang.MatcherConfig{},
		Rpm:    rpm.MatcherConfig{MissingEpochStrategy: version.MissingEpochStrategyAuto},
	})
}

// Match runs Grype's matchers on the SBOM. The SBOM goes through Syft JSON so a
// scan and a later rescan of the stored inventory take the same path.
func (d *DB) Match(ctx context.Context, s *SBOM, location string) ([]findings.Finding, error) {
	var buf bytes.Buffer
	if err := s.Write(&buf); err != nil {
		return nil, err
	}
	return d.MatchJSON(ctx, buf.Bytes(), location)
}

// MatchJSON runs Grype's matchers on an SBOM in any format Syft reads.
func (d *DB) MatchJSON(ctx context.Context, sbomData []byte, location string) ([]findings.Finding, error) {
	cfg := pkg.ProviderConfig{SynthesisConfig: pkg.SynthesisConfig{Distro: pkg.DistroConfig{FixChannels: distro.DefaultFixChannels()}}}
	pkgs, pkgCtx, _, err := pkg.ProvideFromReader(bytes.NewReader(sbomData), cfg)
	if err != nil {
		return nil, fmt.Errorf("read packages for matching: %w", err)
	}
	for i := range pkgs {
		if pkgs[i].Type == syftpkg.GoModulePkg && pkgs[i].Name == "stdlib" {
			pkgs[i].Version = GoReleaseVersion(pkgs[i].Version)
		}
	}
	vm := grype.VulnerabilityMatcher{VulnerabilityProvider: d.provider, Matchers: matchers()}
	matches, _, err := vm.FindMatchesContext(ctx, pkgs, pkgCtx)
	if err != nil {
		return nil, fmt.Errorf("match packages: %w", err)
	}
	var out []findings.Finding
	for _, m := range matches.Sorted() {
		out = append(out, d.finding(m, location))
	}
	return out, nil
}

func (d *DB) finding(m match.Match, location string) findings.Finding {
	v := m.Vulnerability
	f := findings.Finding{
		Location:  location,
		Ecosystem: grypeEcosystem(m.Package),
		Package:   m.Package.Name,
		Version:   m.Package.Version,
		ID:        v.ID,
		Matchers:  []string{findings.MatcherGrype},
		Data:      findings.DataAdvisory,
		Shipped:   true,
	}
	if strings.HasPrefix(v.Namespace, "nvd:") {
		f.Data = findings.DataNVD
	}
	if rm, ok := m.Package.Metadata.(pkg.RpmMetadata); ok && rm.Epoch != nil {
		f.Version = fmt.Sprintf("%d:%s", *rm.Epoch, m.Package.Version)
	}
	for _, up := range m.Package.Upstreams {
		f.SourcePackage = up.Name
		break
	}
	for _, loc := range m.Package.Locations.ToSlice() {
		f.Paths = append(f.Paths, loc.RealPath)
	}
	sort.Strings(f.Paths)
	f.ID, f.Aliases = primaryID(v.ID, v.RelatedVulnerabilities)
	// Grype attaches the metadata (severity, KEV, EPSS) to each vulnerability.
	meta := v.Metadata
	f.Severity = severity(meta)
	if meta != nil {
		f.KEV = len(meta.KnownExploited) > 0
		for _, e := range meta.EPSS {
			f.EPSS = max(f.EPSS, e.EPSS)
		}
	}
	switch v.Fix.State {
	case vulnerability.FixStateFixed:
		f.FixState = findings.FixAvailable
		f.FixedIn = strings.Join(v.Fix.Versions, ", ")
	case vulnerability.FixStateNotFixed:
		f.FixState = findings.FixNone
	case vulnerability.FixStateWontFix:
		f.FixState = findings.FixWontFix
	}
	return f
}

func severity(meta *vulnerability.Metadata) findings.Severity {
	if meta == nil {
		return findings.Unknown
	}
	return findings.ParseSeverity(meta.Severity)
}

func grypeEcosystem(p pkg.Package) string {
	switch p.Type {
	case syftpkg.RpmPkg:
		return inventory.RPM
	case syftpkg.PythonPkg:
		return inventory.Python
	case syftpkg.NpmPkg:
		return inventory.NPM
	case syftpkg.GoModulePkg:
		if p.Name == "stdlib" {
			return inventory.GoStdlib
		}
		return inventory.Go
	case syftpkg.BinaryPkg:
		return inventory.Binary
	default:
		return inventory.Other
	}
}

// primaryID picks the id customers' scanners report, the lowest CVE id when there
// is one, and returns every other id as an alias.
func primaryID(id string, related []vulnerability.Reference) (string, []string) {
	ids := map[string]bool{id: true}
	for _, r := range related {
		ids[r.ID] = true
	}
	all := make([]string, 0, len(ids))
	for i := range ids {
		all = append(all, i)
	}
	sort.Strings(all)
	primary := id
	if !strings.HasPrefix(primary, "CVE-") {
		for _, i := range all {
			if strings.HasPrefix(i, "CVE-") {
				primary = i
				break
			}
		}
	}
	var aliases []string
	for _, i := range all {
		if i != primary {
			aliases = append(aliases, i)
		}
	}
	return primary, aliases
}

var goRelease = regexp.MustCompile(`^go\d+(?:\.\d+)*(?:(?:rc|beta)\d+)?`)

// GoReleaseVersion strips what follows the Go release in a toolchain version:
// Fedora's Go reports go1.27.4-X:nodwarf5, and Grype matches no standard library
// vulnerability for that string (68 for go1.24.0, none for go1.24.0-X:nodwarf5).
func GoReleaseVersion(v string) string {
	if m := goRelease.FindString(v); m != "" {
		return m
	}
	return v
}

// MatchPackages matches packages that no cataloguer found, such as vendored
// files: each becomes a package in a small SBOM that goes through Grype.
func (d *DB) MatchPackages(ctx context.Context, pkgs []inventory.Package, location string) ([]findings.Finding, error) {
	coll := syftpkg.NewCollection()
	for _, p := range pkgs {
		sp := syftpkg.Package{Name: p.Name, Version: p.Version, PURL: p.PURL}
		switch p.Ecosystem {
		case inventory.NPM:
			sp.Type, sp.Language = syftpkg.NpmPkg, syftpkg.JavaScript
		case inventory.Python:
			sp.Type, sp.Language = syftpkg.PythonPkg, syftpkg.Python
		case inventory.Go:
			sp.Type, sp.Language = syftpkg.GoModulePkg, syftpkg.Go
		default:
			return nil, fmt.Errorf("vendored %s: ecosystem %q is not supported; use npm, python or go", p.Name, p.Ecosystem)
		}
		if sp.PURL == "" {
			sp.PURL = PURL(p.Ecosystem, p.Name, p.Version)
		}
		for _, path := range p.Paths {
			sp.Locations.Add(file.NewLocation(path))
		}
		sp.SetID()
		coll.Add(sp)
	}
	s := &SBOM{s: &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: coll}, Descriptor: sbom.Descriptor{Name: "secscan", Version: "vendored"}}}
	return d.Match(ctx, s, location)
}

// PURL builds a package URL for an npm, PyPI or Go package.
func PURL(ecosystem, name, version string) string {
	switch ecosystem {
	case inventory.NPM:
		if strings.HasPrefix(name, "@") {
			return "pkg:npm/%40" + strings.TrimPrefix(name, "@") + "@" + version
		}
		return "pkg:npm/" + name + "@" + version
	case inventory.Python:
		return "pkg:pypi/" + strings.ToLower(name) + "@" + version
	case inventory.Go:
		return "pkg:golang/" + name + "@" + version
	}
	return ""
}
