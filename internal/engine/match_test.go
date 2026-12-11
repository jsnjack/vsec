package engine

import (
	"reflect"
	"slices"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	syftpkg "github.com/anchore/syft/syft/pkg"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

func TestGoReleaseVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"go1.27.4-X:nodwarf5", "go1.27.4"},
		{"go1.27.4", "go1.27.4"},
		{"go1.26rc2", "go1.26rc2"},
		{"go1.25.0 X:boringcrypto", "go1.25.0"},
		{"v1.2.3", "v1.2.3"},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			if got := GoReleaseVersion(c.in); got != c.want {
				t.Errorf("GoReleaseVersion(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestPrimaryID(t *testing.T) {
	cases := []struct {
		name        string
		id          string
		related     []string
		wantID      string
		wantAliases []string
	}{
		{"CVE stays", "CVE-2026-1", []string{"GHSA-x"}, "CVE-2026-1", []string{"GHSA-x"}},
		{"CVE preferred over GHSA", "GHSA-x", []string{"CVE-2026-2", "CVE-2026-1"}, "CVE-2026-1", []string{"CVE-2026-2", "GHSA-x"}},
		{"no CVE", "GO-2026-6278", []string{"GHSA-y"}, "GO-2026-6278", []string{"GHSA-y"}},
		{"duplicates dropped", "CVE-2026-1", []string{"CVE-2026-1"}, "CVE-2026-1", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var refs []vulnerability.Reference
			for _, r := range c.related {
				refs = append(refs, vulnerability.Reference{ID: r})
			}
			id, aliases := primaryID(c.id, refs)
			if id != c.wantID || !reflect.DeepEqual(aliases, c.wantAliases) {
				t.Errorf("primaryID = %s %v, want %s %v", id, aliases, c.wantID, c.wantAliases)
			}
		})
	}
}

func TestFindingRPM(t *testing.T) {
	two := 2
	cases := []struct {
		name        string
		version     string
		epoch       *int
		advisories  []vulnerability.Advisory
		state       vulnerability.FixState
		wantVersion string
		wantAdv     string
		wantState   string
	}{
		{"epoch already in the version", "2:1.35-9.el10_1", &two, nil, vulnerability.FixStateWontFix, "2:1.35-9.el10_1", "", findings.FixWontFix},
		{"epoch added from the metadata", "1.35-9.el10_1", &two, nil, vulnerability.FixStateNotFixed, "2:1.35-9.el10_1", "", findings.FixNone},
		{"advisory kept", "2.39-58.el10_1.7.alma.1", nil, []vulnerability.Advisory{{ID: "ALSA-2025:9431"}}, vulnerability.FixStateFixed, "2.39-58.el10_1.7.alma.1", "ALSA-2025:9431", findings.FixAvailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference:  vulnerability.Reference{ID: "CVE-2025-15281", Namespace: "alma:distro:almalinux:10"},
					Fix:        vulnerability.Fix{State: c.state, Versions: []string{"0:2.39-113.el10"}},
					Advisories: c.advisories,
				},
				Package: pkg.Package{Name: "glibc", Version: c.version, Type: syftpkg.RpmPkg, Metadata: pkg.RpmMetadata{Epoch: c.epoch}},
			}
			f := (&DB{}).finding(m, "almalinux")
			if f.Version != c.wantVersion || f.Advisory != c.wantAdv || f.FixState != c.wantState {
				t.Errorf("finding = version %q, advisory %q, state %q; want %q, %q, %q", f.Version, f.Advisory, f.FixState, c.wantVersion, c.wantAdv, c.wantState)
			}
		})
	}
}

func TestGoVersions(t *testing.T) {
	cases := []struct {
		ecosystem string
		in, want  []string
	}{
		{inventory.Go, []string{"1.2.7", "v0.60.0"}, []string{"v1.2.7", "v0.60.0"}},
		{inventory.GoStdlib, []string{"1.27.5", "go1.26.9"}, []string{"go1.27.5", "go1.26.9"}},
		{inventory.Python, []string{"1.2.7"}, []string{"1.2.7"}},
	}
	for _, c := range cases {
		if got := goVersions(c.ecosystem, c.in); !slices.Equal(got, c.want) {
			t.Errorf("goVersions(%s, %v) = %v, want %v", c.ecosystem, c.in, got, c.want)
		}
	}
}

func TestEcosystemOf(t *testing.T) {
	cases := []struct {
		typ  syftpkg.Type
		name string
		want string
	}{
		{syftpkg.GoModulePkg, "stdlib", inventory.GoStdlib},
		{syftpkg.GoModulePkg, "golang.org/x/net", inventory.Go},
		{syftpkg.JavaPkg, "tunnel", inventory.Java},
		{syftpkg.GithubActionWorkflowPkg, "ci", inventory.Actions},
		{syftpkg.TerraformPkg, "aws", "terraform"},
		{syftpkg.UnknownPkg, "x", inventory.Other},
	}
	for _, c := range cases {
		if got := ecosystemOf(c.typ, c.name); got != c.want {
			t.Errorf("ecosystemOf(%s, %s) = %q, want %q", c.typ, c.name, got, c.want)
		}
	}
}

func TestRaterOf(t *testing.T) {
	for namespace, want := range map[string]string{
		"debian:distro:debian:11":    "Debian",
		"github:language:javascript": "GitHub",
		"rhel:distro:redhat:9":       "Red Hat",
		"alma:distro:almalinux:10":   "AlmaLinux",
		"nvd:cpe":                    "NVD",
		"hummingbird:distro:x:1":     "hummingbird", // a provider without a name: its id
		"":                           "",
	} {
		if got := raterOf(namespace); got != want {
			t.Errorf("raterOf(%q) = %q, want %q", namespace, got, want)
		}
	}
}

// Kernel CVEs reach packages built from the kernel's source package through
// it; as the Grype CLI does, vsec reports them on the kernel, not on its
// headers.
func TestKernelHeadersIgnored(t *testing.T) {
	cases := []struct {
		name     string
		pkg      string
		typ      syftpkg.Type
		upstream string
		via      match.Type
		ignored  bool
	}{
		{"linux-libc-dev through the linux source package", "linux-libc-dev", syftpkg.DebPkg, "linux", match.ExactIndirectMatch, true},
		{"Debian kernel headers", "linux-headers-6.1.0-18-amd64", syftpkg.DebPkg, "linux", match.ExactIndirectMatch, true},
		{"Debian kbuild", "linux-kbuild-6.1", syftpkg.DebPkg, "linux", match.ExactIndirectMatch, true},
		{"RPM kernel-headers", "kernel-headers", syftpkg.RpmPkg, "kernel", match.ExactIndirectMatch, true},
		{"the kernel image itself", "linux-image-6.1.0-18-amd64", syftpkg.DebPkg, "linux", match.ExactIndirectMatch, false},
		{"linux-libc-dev's own record", "linux-libc-dev", syftpkg.DebPkg, "linux", match.ExactDirectMatch, false},
		{"another package through its source", "libssl3", syftpkg.DebPkg, "openssl", match.ExactIndirectMatch, false},
	}
	rules := (&DB{}).vulnerabilityMatcher().IgnoreRules
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := match.Match{
				Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "CVE-2024-26581", Namespace: "debian:distro:debian:12"}},
				Package:       pkg.Package{ID: pkg.ID(c.pkg), Name: c.pkg, Version: "6.1.76-1", Type: c.typ, Upstreams: []pkg.UpstreamPackage{{Name: c.upstream}}},
				Details:       match.Details{{Type: c.via, Matcher: match.DpkgMatcher}},
			}
			_, ignored := match.ApplyIgnoreRules(match.NewMatches(m), rules)
			if got := len(ignored) == 1; got != c.ignored {
				t.Errorf("ignored = %v, want %v", got, c.ignored)
			}
		})
	}
}

// Kernel images and modules found as files are not matched: with CPEs on,
// the stock matcher gave a rescue kernel image every Linux CVE in NVD. The
// kernel RPM and other binaries are still matched.
func TestMatchableLeavesOutKernelImages(t *testing.T) {
	in := []pkg.Package{
		{Name: "linux-kernel", Version: "6.17.1-300.fc43.x86_64", Type: syftpkg.LinuxKernelPkg},
		{Name: "nvidia", Version: "580.95", Type: syftpkg.LinuxKernelModulePkg},
		{Name: "kernel-core", Version: "7.3.8-300.fc45", Type: syftpkg.RpmPkg},
		{Name: "node", Version: "18.0.0", Type: syftpkg.BinaryPkg},
	}
	var got []string
	for _, p := range matchable(in) {
		got = append(got, p.Name)
	}
	if want := []string{"kernel-core", "node"}; !reflect.DeepEqual(got, want) {
		t.Errorf("matchable = %v, want %v", got, want)
	}
}
