package engine

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
)

// These tests need an installed Grype database (VSEC_GRYPE_DB, the directory
// that holds 6/vulnerability.db) and, for the image case, network access.
func integrationDB(t *testing.T) *DB {
	t.Helper()
	dir := os.Getenv("VSEC_GRYPE_DB")
	if dir == "" || testing.Short() {
		t.Skip("set VSEC_GRYPE_DB to run integration tests")
	}
	db, err := OpenDB(dir)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	return db
}

func TestIntegrationDirectory(t *testing.T) {
	db := integrationDB(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.19.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "ignored"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored", "requirements.txt"), []byte("urllib3==1.20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _, err := CatalogDir(context.Background(), dir, []string{"./ignored"}, "test")
	if err != nil {
		t.Fatalf("catalogue: %v", err)
	}
	for _, p := range s.Packages() {
		if p.Name == "urllib3" {
			t.Errorf("excluded directory was catalogued: %+v", p)
		}
	}
	found, err := db.Match(context.Background(), s, "source")
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	if len(found) == 0 {
		t.Fatal("no findings for requests 2.19.0")
	}
	for _, f := range found {
		if f.Package != "requests" || f.Ecosystem != inventory.Python {
			t.Errorf("unexpected finding %+v", f)
		}
	}
	providers, err := db.Providers()
	if err != nil {
		t.Fatal(err)
	}
	if missing := missingProviders(providers); len(missing) > 0 {
		t.Errorf("missing providers %v in %v", missing, providers)
	}
}

func TestIntegrationRegistryImage(t *testing.T) {
	db := integrationDB(t)
	ref := os.Getenv("VSEC_TEST_IMAGE")
	if ref == "" {
		ref = "quay.io/fedora/fedora-minimal:44"
	}
	client := registry.New(t.TempDir())
	ctx := context.Background()
	for round := range 2 {
		img, err := client.Resolve(ctx, ref, nil)
		if err != nil {
			t.Fatalf("resolve %s: %v", ref, err)
		}
		s, bins, err := CatalogImage(ctx, img.Image, ref, img.Digest, t.TempDir(), "test", func(string) {})
		if err != nil {
			t.Fatalf("catalogue %s: %v", ref, err)
		}
		if d := s.Distro(); d.ID != "fedora" {
			t.Errorf("distro = %+v, want fedora", d)
		}
		rpms := 0
		for _, p := range s.Packages() {
			if p.Ecosystem == inventory.RPM {
				rpms++
				// gpg-pubkey entries are signing keys, not packages, and have no source.
				if p.SourceRPM == "" && p.Name != "gpg-pubkey" {
					t.Errorf("RPM %s has no source RPM", p.Name)
				}
			}
		}
		if rpms < 50 {
			t.Errorf("only %d RPMs", rpms)
		}
		if _, err := db.Match(ctx, s, "image"); err != nil {
			t.Fatalf("match: %v", err)
		}
		stats := client.Cache().Stats()
		t.Logf("round %d: %d RPMs, %d Go binaries, cache %+v", round, rpms, len(bins), stats)
		if round == 1 && stats.FromCache == 0 {
			t.Error("second round downloaded every layer again")
		}
	}
}

// Fedora's Go reports versions such as go1.27.4-X:nodwarf5. Grype must match the
// standard library with that version as it does with the plain one.
func TestIntegrationFedoraGoVersion(t *testing.T) {
	db := integrationDB(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/hello\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nimport \"net/http\"\n\nfunc main() { _ = http.ListenAndServe(\":0\", nil) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", "hello", ".")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if err := os.Remove(filepath.Join(dir, "main.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "go.mod")); err != nil {
		t.Fatal(err)
	}
	s, _, err := CatalogDir(context.Background(), dir, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := s.Write(&buf); err != nil {
		t.Fatal(err)
	}
	stdlib := regexp.MustCompile(`"name":"stdlib","version":"(go[^"]*)"`)
	m := stdlib.FindSubmatch(buf.Bytes())
	if m == nil {
		t.Fatal("no stdlib package in the SBOM")
	}
	t.Logf("stdlib version in SBOM: %s", m[1])
	count := func(version string) int {
		data := stdlib.ReplaceAll(buf.Bytes(), []byte(`"name":"stdlib","version":"`+version+`"`))
		found, err := db.MatchJSON(context.Background(), data, "binary")
		if err != nil {
			t.Fatalf("match %s: %v", version, err)
		}
		n := 0
		for _, f := range found {
			if f.Ecosystem == inventory.GoStdlib {
				n++
			}
		}
		return n
	}
	plain, fedora := count("go1.24.0"), count("go1.24.0-X:nodwarf5")
	t.Logf("stdlib findings: go1.24.0 %d, go1.24.0-X:nodwarf5 %d", plain, fedora)
	if plain == 0 {
		t.Fatal("no stdlib findings for go1.24.0")
	}
	if fedora != plain {
		t.Errorf("Fedora version string gives %d stdlib findings, plain gives %d", fedora, plain)
	}
}

// A finding only govulncheck reports gets its severity, KEV and EPSS from the
// Grype database by its CVE and GitHub ids.
func TestIntegrationEnrich(t *testing.T) {
	db := integrationDB(t)
	fs := []findings.Finding{{
		ID: "CVE-2023-44487", Aliases: []string{"GHSA-qppj-fm5r-hxr3", "GO-2023-2102"},
		Ecosystem: inventory.Go, Package: "golang.org/x/net", Version: "v0.16.0",
		Matchers: []string{findings.MatcherGovulncheck},
	}}
	if err := db.Enrich(fs); err != nil {
		t.Fatal(err)
	}
	f := fs[0]
	t.Logf("severity %v, KEV %v, EPSS %v", f.Severity, f.KEV, f.EPSS)
	if f.Severity == findings.Unknown || !f.KEV || f.EPSS == 0 {
		t.Errorf("CVE-2023-44487 was not enriched: severity %v, KEV %v, EPSS %v", f.Severity, f.KEV, f.EPSS)
	}
}

// Software found inside a third-party RPM is matched by the CPEs NVD's data
// names it by, each with its own form of the version, and a module NVD has
// no CPE for yet by its name under any vendor.
func TestIntegrationThirdPartyCPEs(t *testing.T) {
	db := integrationDB(t)
	cases := []struct {
		name, version string
		cpes          []string
		want, not     string
	}{
		{"nginx", "1.20.0", []string{"cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*", "cpe:2.3:a:nginx:nginx:1.20.0:*:*:*:*:*:*:*"}, "CVE-2021-23017", ""},
		{"nginx", "1.31.9", []string{"cpe:2.3:a:f5:nginx:1.31.9:*:*:*:*:*:*:*", "cpe:2.3:a:nginx:nginx:1.31.9:*:*:*:*:*:*:*"}, "", "CVE-2021-23017"},
		{"luajit2", "2.1-20231117", []string{"cpe:2.3:a:openresty:luajit2:2.1-20231117:*:*:*:*:*:*:*", "cpe:2.3:a:luajit:luajit:2.1.1700179200:*:*:*:*:*:*:*"}, "CVE-2024-25177", ""},
		{"luajit2", "2.1-20261023", []string{"cpe:2.3:a:openresty:luajit2:2.1-20261023:*:*:*:*:*:*:*", "cpe:2.3:a:luajit:luajit:2.1.1792727891:*:*:*:*:*:*:*"}, "", "CVE-2024-25177"},
		{"njs", "0.7.1", []string{"cpe:2.3:a:*:njs:0.7.1:*:*:*:*:*:*:*"}, "CVE-2022-25139", ""},
	}
	for _, c := range cases {
		t.Run(c.name+" "+c.version, func(t *testing.T) {
			pkg := inventory.Package{Ecosystem: inventory.Binary, Name: c.name, Version: c.version, CPEs: c.cpes, Paths: []string{"/usr/bin/" + c.name}, RPM: "custom", Shipped: true}
			found, _, err := db.MatchPackages(context.Background(), []inventory.Package{pkg}, "image", nil)
			if err != nil {
				t.Fatal(err)
			}
			ids := map[string]bool{}
			for _, f := range found {
				ids[f.ID] = true
				for _, a := range f.Aliases {
					ids[a] = true
				}
			}
			if c.want != "" && !ids[c.want] {
				t.Errorf("found %v, want %s", ids, c.want)
			}
			if c.not != "" && ids[c.not] {
				t.Errorf("found %s, which this version fixes", c.not)
			}
		})
	}
}
