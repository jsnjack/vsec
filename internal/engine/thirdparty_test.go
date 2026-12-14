package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"

	"github.com/jsnjack/vsec/internal/inventory"
)

// rpm is an installed RPM with its vendor and the files it lists.
func installedRPM(name, vendor string, files ...string) syftpkg.Package {
	var records []syftpkg.RpmFileRecord
	for _, f := range files {
		records = append(records, syftpkg.RpmFileRecord{Path: f, Mode: regularFile | 0o755})
	}
	return hostPkg(name, syftpkg.RpmPkg, "rpm-db-cataloger", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
		syftpkg.RpmDBEntry{Name: name, Version: "1.0", Release: "1.fc44", Vendor: vendor, Files: records})
}

func rpmSBOM(pkgs ...syftpkg.Package) *sbom.SBOM {
	return &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: syftpkg.NewCollection(pkgs...)}}
}

func names(pkgs []syftpkg.Package) string {
	var out []string
	for _, p := range pkgs {
		out = append(out, p.Name)
	}
	return strings.Join(out, ", ")
}

// An RPM is third-party when its vendor is not the distribution's, which
// is the vendor of the RPM that owns os-release; an RPM without a vendor,
// as rpmbuild leaves it, is third-party too.
func TestThirdPartyRPMs(t *testing.T) {
	release := installedRPM("fedora-release-common", "Fedora Project", "/usr/lib/os-release")
	cases := []struct {
		name       string
		pkgs       []syftpkg.Package
		vendor     string
		thirdParty string
	}{
		{"own build and another vendor's", []syftpkg.Package{release, installedRPM("bash", "Fedora Project"), installedRPM("nginx-custom", ""), installedRPM("chrome", "Example Inc."), installedRPM("gpg-pubkey", "")},
			"Fedora Project", "chrome, nginx-custom"},
		{"only the distribution's", []syftpkg.Package{release, installedRPM("bash", "Fedora Project")}, "Fedora Project", ""},
		{"no os-release: the vendor most RPMs have", []syftpkg.Package{installedRPM("bash", "Fedora Project"), installedRPM("curl", "Fedora Project"), installedRPM("tool", "")},
			"Fedora Project", "tool"},
		{"no vendor at all: nothing to tell", []syftpkg.Package{installedRPM("bash", ""), installedRPM("tool", "")}, "", ""},
		{"no RPMs", nil, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vendor, got := thirdPartyRPMs(rpmSBOM(c.pkgs...))
			if vendor != c.vendor || names(got) != c.thirdParty {
				t.Errorf("thirdPartyRPMs = %q, %q; want %q, %q", vendor, names(got), c.vendor, c.thirdParty)
			}
		})
	}
	t.Run("a saved SBOM lists them as not read inside", func(t *testing.T) {
		tp := (&SBOM{s: rpmSBOM(release, installedRPM("nginx-custom", ""))}).ThirdParty()
		if !tp.Unread || len(tp.RPMs) != 1 || tp.RPMs[0].Name != "nginx-custom" || tp.RPMs[0].Version != "1.0-1.fc44" {
			t.Errorf("ThirdParty = %+v", tp)
		}
		if tp := (&SBOM{s: rpmSBOM(release)}).ThirdParty(); tp.Unread || tp.RPMs == nil {
			t.Errorf("ThirdParty without any = %+v, want read and an empty list", tp)
		}
	})
}

func TestRPMPaths(t *testing.T) {
	cases := map[string][]string{
		"/usr/bin/nginx":    {"/usr/bin/nginx"},
		"/lib64/libfoo.so":  {"/lib64/libfoo.so", "/usr/lib64/libfoo.so"},
		"/sbin/nginx":       {"/sbin/nginx", "/usr/sbin/nginx", "/usr/bin/nginx"},
		"/usr/sbin/nginx":   {"/usr/sbin/nginx", "/usr/bin/nginx"},
		"/usr/lib/libx.so1": {"/usr/lib/libx.so1"},
	}
	for in, want := range cases {
		if got := rpmPaths(in); !slices.Equal(got, want) {
			t.Errorf("rpmPaths(%s) = %v, want %v", in, got, want)
		}
	}
}

// nginx -V prints the configure arguments the binary keeps; each module
// added from a source directory named after its release is identified.
func TestNginxModules(t *testing.T) {
	data := []byte("\x00nginx version: nginx/1.31.9\x00built with OpenSSL\x00configure arguments: --prefix=/usr " +
		"--add-dynamic-module=/build/lua-nginx-module-0.10.29 --add-module='../headers-more-nginx-module-0.41' " +
		"--add-module=/build/ngx_http_redis-0.4.1-cmm --add-dynamic-module=/build/njs-1.0.2/nginx " +
		"--add-module=/build/echo-nginx-module --with-cc-opt='-O2'\x00")
	got := nginxModules(data)
	var lines []string
	for _, in := range got {
		lines = append(lines, in.Name+" "+in.Version+" "+strings.Join(in.CPEs, " "))
	}
	want := []string{
		"lua-nginx-module 0.10.29 cpe:2.3:a:openresty:lua-nginx-module:0.10.29:*:*:*:*:*:*:*",
		"headers-more-nginx-module 0.41 cpe:2.3:a:*:headers-more-nginx-module:0.41:*:*:*:*:*:*:*",
		"ngx_http_redis 0.4.1-cmm cpe:2.3:a:*:ngx_http_redis:0.4.1-cmm:*:*:*:*:*:*:*",
		"njs 1.0.2 cpe:2.3:a:f5:njs:1.0.2:*:*:*:*:*:*:* cpe:2.3:a:nginx:njs:1.0.2:*:*:*:*:*:*:*",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("nginxModules =\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if got := nginxModules([]byte("nginx version: nginx/1.31.9")); got != nil {
		t.Errorf("without configure arguments = %+v", got)
	}
}

// LuaJIT 2.1 builds are named by the time of their last commit; OpenResty's
// fork names its releases by that date, and NVD names the two apart.
func TestLuaJIT(t *testing.T) {
	upstream := luaJIT([]byte("\x00LuaJIT 2.1.1792727891\x00"))
	if len(upstream) != 1 || upstream[0].Name != "luajit" || upstream[0].Version != "2.1.1792727891" ||
		!slices.Equal(upstream[0].CPEs, []string{"cpe:2.3:a:luajit:luajit:2.1.1792727891:*:*:*:*:*:*:*"}) {
		t.Errorf("LuaJIT = %+v", upstream)
	}
	fork := luaJIT([]byte("\x00LuaJIT 2.1.1792727891\x00thread.exdata\x00"))
	if len(fork) != 1 || fork[0].Name != "luajit2" || fork[0].Version != "2.1-20261023" ||
		!slices.Equal(fork[0].CPEs, []string{"cpe:2.3:a:openresty:luajit2:2.1-20261023:*:*:*:*:*:*:*", "cpe:2.3:a:luajit:luajit:2.1.1792727891:*:*:*:*:*:*:*"}) {
		t.Errorf("OpenResty's LuaJIT = %+v", fork)
	}
	if got := luaJIT([]byte("Lua 5.4.6")); got != nil {
		t.Errorf("Lua = %+v", got)
	}
}

// Inside a third-party RPM, Syft's classifiers and vsec's own read the
// files the RPM owns, and nothing else: the same binary outside it is the
// image's, which Syft's own run reports.
func TestIdentifyThirdParty(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) string {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	nginx := write("usr/bin/nginx", "\x00nginx version: nginx/1.31.9\x00configure arguments: --add-dynamic-module=/b/njs-1.0.2/nginx\x00")
	lib := write("usr/lib/libluajit-5.1.so.2.1.1792727891", "\x00LuaJIT 2.1.1792727891\x00thread.exdata\x00")
	other := write("opt/other/nginx", "\x00nginx version: nginx/1.20.0\x00")
	conf := write("etc/nginx/nginx.conf", "worker_processes 1;")
	release := installedRPM("fedora-release-common", "Fedora Project", "/usr/lib/os-release")
	custom := installedRPM("nginx-custom", "", nginx, lib, conf)
	resolver := file.NewMockResolverForPaths(nginx, lib, other, conf)

	tp, err := identifyThirdParty(context.Background(), rpmSBOM(release, custom), resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Vendor != "Fedora Project" || len(tp.RPMs) != 1 || tp.RPMs[0].Name != "nginx-custom" {
		t.Fatalf("third-party RPMs = %+v", tp)
	}
	var got []string
	for _, in := range tp.RPMs[0].Inside {
		got = append(got, in.Name+" "+in.Version+" "+in.FoundBy+" "+strings.TrimPrefix(strings.Join(in.Paths, ","), dir))
	}
	want := []string{
		"luajit2 2.1-20261023 vsec-luajit /usr/lib/libluajit-5.1.so.2.1.1792727891",
		"nginx 1.31.9 nginx-binary /usr/bin/nginx",
		"njs 1.0.2 vsec-nginx-module /usr/bin/nginx",
	}
	if !slices.Equal(got, want) {
		t.Errorf("inside =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	t.Run("packages to match carry the RPM and the CPEs", func(t *testing.T) {
		pkgs := tp.Packages()
		i := slices.IndexFunc(pkgs, func(p inventory.Package) bool { return p.Name == "nginx" })
		if i < 0 || pkgs[i].RPM != "nginx-custom" || pkgs[i].Ecosystem != inventory.Binary || len(pkgs[i].CPEs) != 2 {
			t.Errorf("packages = %+v", pkgs)
		}
	})
	t.Run("a host's SBOM keeps the classifiers' packages", func(t *testing.T) {
		found := hostPkg("nginx", syftpkg.BinaryPkg, "binary-classifier-cataloger", nginx, nil)
		tp, err := identifyThirdParty(context.Background(), rpmSBOM(release, custom), resolver, []syftpkg.Package{found})
		if err != nil {
			t.Fatal(err)
		}
		if n := len(tp.RPMs[0].Inside); n != 3 || tp.RPMs[0].Inside[1].FoundBy != "binary-classifier-cataloger" {
			t.Errorf("inside = %+v", tp.RPMs[0].Inside)
		}
	})
}
