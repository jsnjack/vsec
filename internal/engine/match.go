package engine

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/dpkg"
	"github.com/anchore/grype/grype/matcher/rpm"
	"github.com/anchore/grype/grype/matcher/stock"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// matchers are Grype's default matchers with the Grype CLI's default settings.
func matchers() []match.Matcher {
	return matcher.NewDefaultMatchers(matcherConfig())
}

// matcherConfig is the Grype CLI's default matcher configuration
// (defaultMatchConfig in cmd/grype/cli/options/match.go, as getMatcherConfig
// in cmd/grype/cli/commands/root.go passes it on). Only the stock matcher uses
// CPEs: it matches the packages that have no ecosystem in the database, such
// as binaries Syft's classifier recognises (node, openssl) and JDKs, which
// match by CPE alone. TestMatcherConfigIsGrypeCLIDefault fails when a Grype
// upgrade changes these defaults.
func matcherConfig() matcher.Config {
	return matcher.Config{
		Stock: stock.MatcherConfig{UseCPEs: true},
		Dpkg:  dpkg.MatcherConfig{MissingEpochStrategy: version.MissingEpochStrategyZero},
		Rpm:   rpm.MatcherConfig{MissingEpochStrategy: version.MissingEpochStrategyAuto},
	}
}

// ignoreKernelHeaders are the ignore rules the Grype CLI adds unless asked to
// match kernel headers (ignoreLinuxKernelHeaders in
// cmd/grype/cli/commands/root.go): packages built from the kernel's source
// package, such as linux-libc-dev, carry the kernel's CVEs through it but
// none of the kernel's code.
var ignoreKernelHeaders = []match.IgnoreRule{
	{Package: match.IgnoreRulePackage{Name: "kernel-headers", UpstreamName: "kernel", Type: string(syftpkg.RpmPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux(-.*)?-headers-.*", UpstreamName: "linux.*", Type: string(syftpkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux-libc-dev", UpstreamName: "linux", Type: string(syftpkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux-kbuild-.*", UpstreamName: "linux.*", Type: string(syftpkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
}

// vulnerabilityMatcher is Grype's matcher with the Grype CLI's default
// matchers and ignore rules.
func (d *DB) vulnerabilityMatcher() grype.VulnerabilityMatcher {
	return grype.VulnerabilityMatcher{VulnerabilityProvider: d.provider, Matchers: matchers(), IgnoreRules: ignoreKernelHeaders}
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
	out, _, err := d.MatchSetAside(ctx, sbomData, location)
	return out, err
}

// MatchSetAside is MatchJSON that also returns the matches Grype's ignore
// rules set aside, such as a language package's match that the distribution
// package installing it fixed, each with the rule.
func (d *DB) MatchSetAside(ctx context.Context, sbomData []byte, location string) ([]findings.Finding, []findings.SetAside, error) {
	pkgs, pkgCtx, err := readPackages(sbomData)
	if err != nil {
		return nil, nil, err
	}
	vm := d.vulnerabilityMatcher()
	matches, ignored, err := vm.FindMatchesContext(ctx, pkgs, pkgCtx)
	if err != nil {
		return nil, nil, fmt.Errorf("match packages: %w", err)
	}
	var out []findings.Finding
	for _, m := range matches.Sorted() {
		out = append(out, d.finding(m, location))
	}
	var aside []findings.SetAside
	for _, im := range ignored {
		aside = append(aside, findings.SetAside{Finding: d.finding(im.Match, location), Reason: ignoreReason(im.AppliedIgnoreRules)})
	}
	return out, aside, nil
}

// readPackages reads the packages of an SBOM as Grype matches them.
func readPackages(sbomData []byte) ([]pkg.Package, pkg.Context, error) {
	cfg := pkg.ProviderConfig{SynthesisConfig: pkg.SynthesisConfig{Distro: pkg.DistroConfig{FixChannels: distro.DefaultFixChannels()}}}
	pkgs, pkgCtx, _, err := pkg.ProvideFromReader(bytes.NewReader(sbomData), cfg)
	if err != nil {
		return nil, pkg.Context{}, fmt.Errorf("read packages for matching: %w", err)
	}
	pkgs = matchable(pkgs)
	for i := range pkgs {
		if pkgs[i].Type == syftpkg.GoModulePkg && pkgs[i].Name == "stdlib" {
			pkgs[i].Version = GoReleaseVersion(pkgs[i].Version)
		}
	}
	return pkgs, pkgCtx, nil
}

// ignoreReason says which of Grype's rules set a match aside: the reason a
// rule gives, such as "Distro Fixed" when the distribution package that
// installs a language package fixed the vulnerability, or the package the
// rule names, as the kernel header rules do.
func ignoreReason(rules []match.IgnoreRule) string {
	var reasons []string
	for _, r := range rules {
		switch {
		case r.Reason != "":
			reasons = append(reasons, r.Reason)
		case r.Package.Name != "":
			reasons = append(reasons, "the rule for "+r.Package.Name)
		}
	}
	if len(reasons) == 0 {
		return "an ignore rule of Grype's set it aside"
	}
	slices.Sort(reasons)
	return "Grype set it aside: " + strings.Join(slices.Compact(reasons), ", ")
}

// matchable leaves out the kernel images and modules Syft found as files.
// vsec does not match kernel images: an RPM's kernel is matched as the RPM,
// and with CPEs on, Grype's stock matcher gives a kernel image every Linux
// CVE in NVD, 9,231 for one Fedora rescue kernel.
func matchable(pkgs []pkg.Package) []pkg.Package {
	return slices.DeleteFunc(pkgs, func(p pkg.Package) bool {
		return p.Type == syftpkg.LinuxKernelPkg || p.Type == syftpkg.LinuxKernelModulePkg
	})
}

func (d *DB) finding(m match.Match, location string) findings.Finding {
	v := m.Vulnerability
	f := findings.Finding{
		Location:  location,
		Ecosystem: ecosystemOf(m.Package.Type, m.Package.Name),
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
	// Syft writes an RPM's epoch into its version already when it has one, as
	// AlmaLinux's tar 2:1.35-9.el10_1.
	if rm, ok := m.Package.Metadata.(pkg.RpmMetadata); ok && rm.Epoch != nil && !strings.Contains(m.Package.Version, ":") {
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
	// Grype attaches the metadata (severity, KEV, EPSS, CVSS, …) to each vulnerability.
	meta := v.Metadata
	f.Severity = severity(meta)
	if f.Severity != findings.Unknown {
		f.SeverityFrom = raterOf(meta.Namespace)
	}
	if meta != nil {
		f.KEV = len(meta.KnownExploited) > 0
		for _, e := range meta.EPSS {
			f.EPSS = max(f.EPSS, e.EPSS)
		}
	}
	f.Details = detailsOf(meta)
	if meta != nil {
		f.GoReport = findings.GoReportOf(meta.URLs)
	}
	f.Details.Status = recordStatus(v.Status)
	// The distribution's advisory, such as ALSA-2025:9431 or RHSA-2025:9431.
	for _, a := range v.Advisories {
		if a.ID != "" && a.ID != f.ID {
			f.Advisory = a.ID
			break
		}
	}
	switch v.Fix.State {
	case vulnerability.FixStateFixed:
		f.FixState = findings.FixAvailable
		f.FixedIn = strings.Join(goVersions(f.Ecosystem, v.Fix.Versions), ", ")
		f.FixDate = fixDate(v.Fix)
	case vulnerability.FixStateNotFixed:
		f.FixState = findings.FixNone
	case vulnerability.FixStateWontFix:
		f.FixState = findings.FixWontFix
	}
	return f
}

// raters name the Grype providers whose severity a finding shows; any other
// provider is shown by its id.
var raters = map[string]string{
	"alma": "AlmaLinux", "alpine": "Alpine", "amazon": "Amazon Linux", "arch": "Arch Linux", "bitnami": "Bitnami",
	"chainguard": "Chainguard", "chainguard-libraries": "Chainguard", "debian": "Debian", "fedora": "Fedora",
	"github": "GitHub", "govulndb": "the Go vulnerability database", "mariner": "Azure Linux", "nvd": "NVD", "oracle": "Oracle Linux",
	"photon": "Photon OS", "rhel": "Red Hat", "sles": "SUSE", "ubuntu": "Ubuntu", "wolfi": "Wolfi",
}

// raterOf names who rated a Grype record's severity, from the record's
// namespace, such as debian:distro:debian:11 or github:language:javascript.
func raterOf(namespace string) string {
	provider, _, _ := strings.Cut(namespace, ":")
	if name := raters[provider]; name != "" {
		return name
	}
	return provider
}

func severity(meta *vulnerability.Metadata) findings.Severity {
	if meta == nil {
		return findings.Unknown
	}
	return findings.ParseSeverity(meta.Severity)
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
// files or software inside a third-party RPM: each becomes a package in a
// small SBOM that goes through Grype. With keep, it also returns the records
// that name them, as Records does.
func (d *DB) MatchPackages(ctx context.Context, pkgs []inventory.Package, location string, keep func([]string) bool) ([]findings.Finding, []findings.Record, error) {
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
		case inventory.Binary:
			if len(p.CPEs) == 0 {
				return nil, nil, fmt.Errorf("vendored %s: ecosystem %q is not supported; use npm, python or go", p.Name, p.Ecosystem)
			}
			// Software found inside a third-party RPM: Grype's stock
			// matcher reads NVD's data by its CPEs.
			sp.Type = syftpkg.BinaryPkg
			for _, c := range p.CPEs {
				parsed, err := cpe.New(c, cpe.DeclaredSource)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: %w", p.Name, err)
				}
				sp.CPEs = append(sp.CPEs, parsed)
			}
		default:
			return nil, nil, fmt.Errorf("vendored %s: ecosystem %q is not supported; use npm, python or go", p.Name, p.Ecosystem)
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
	s := &SBOM{s: &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: coll}, Descriptor: sbom.Descriptor{Name: "vsec", Version: "vendored"}}}
	fs, err := d.Match(ctx, s, location)
	if err != nil || keep == nil {
		return fs, nil, err
	}
	var buf bytes.Buffer
	if err := s.Write(&buf); err != nil {
		return nil, nil, err
	}
	rs, err := d.Records(ctx, buf.Bytes(), location, keep)
	return fs, rs, err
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

// goVersions writes Go fixed versions as Go does, as govulncheck reports them:
// v1.2.7 for a module and go1.27.5 for the standard library. Grype's data has
// 1.2.7 for both.
func goVersions(ecosystem string, versions []string) []string {
	prefix := map[string]string{inventory.Go: "v", inventory.GoStdlib: "go"}[ecosystem]
	if prefix == "" {
		return versions
	}
	out := make([]string, len(versions))
	for i, v := range versions {
		if v != "" && v[0] >= '0' && v[0] <= '9' {
			v = prefix + v
		}
		out[i] = v
	}
	return out
}
