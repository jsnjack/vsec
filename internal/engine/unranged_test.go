package engine

import (
	"fmt"
	"reflect"
	"testing"

	v6 "github.com/anchore/grype/grype/db/v6"

	"github.com/jsnjack/vsec/internal/findings"
)

// Unranged gives the CVEs that distributions name for a program while NVD
// gives no versions for them: not those NVD analysed, rejected or gives a
// range for already, nor another package's or a language's.
func TestUnranged(t *testing.T) {
	dir := t.TempDir()
	w, err := v6.NewWriter(v6.Config{DBDirPath: dir, CacheSizeKiB: 1024})
	if err != nil {
		t.Fatal(err)
	}
	vuln := func(provider, name string, status v6.VulnerabilityStatus) *v6.VulnerabilityHandle {
		h := &v6.VulnerabilityHandle{Name: name, Status: status, ProviderID: provider,
			Provider: &v6.Provider{ID: provider, Version: "1", Processor: "test"}, BlobValue: &v6.VulnerabilityBlob{ID: name}}
		if err := w.AddVulnerabilities(h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	named := func(provider, id, ecosystem, pkg, fixed string) {
		h := &v6.AffectedPackageHandle{Vulnerability: vuln(provider, id, v6.VulnerabilityActive), Package: &v6.Package{Ecosystem: ecosystem, Name: pkg},
			BlobValue: &v6.PackageBlob{Ranges: []v6.Range{{Version: v6.Version{Constraint: "< " + fixed}, Fix: &v6.Fix{Version: fixed, State: v6.FixedStatus}}}}}
		h.VulnerabilityID = h.Vulnerability.ID
		if ecosystem != "npm" {
			h.OperatingSystem = &v6.OperatingSystem{Name: provider, MajorVersion: "3"}
		}
		if err := w.AddAffectedPackages(h); err != nil {
			t.Fatal(err)
		}
	}
	vuln("nvd", "CVE-2026-1", v6.VulnerabilityAnalyzing)
	named("alpine", "CVE-2026-1", "apk", "nginx", "1.30.9-r0")
	named("debian", "CVE-2026-1", "deb", "nginx", "1.30.6-8")
	named("alpine", "CVE-2026-2", "apk", "nginx", "1.30.9-r0") // NVD does not have it
	vuln("nvd", "CVE-2026-3", v6.VulnerabilityActive)
	named("alpine", "CVE-2026-3", "apk", "nginx", "1.30.9-r0")
	vuln("nvd", "CVE-2026-4", v6.VulnerabilityRejected)
	named("alpine", "CVE-2026-4", "apk", "nginx", "1.30.9-r0")
	ranged := vuln("nvd", "CVE-2026-5", v6.VulnerabilityAnalyzing)
	named("alpine", "CVE-2026-5", "apk", "nginx", "1.30.9-r0")
	if err := w.AddAffectedCPEs(&v6.AffectedCPEHandle{VulnerabilityID: ranged.ID, CPE: &v6.Cpe{Part: "a", Vendor: "f5", Product: "nginx"},
		BlobValue: &v6.PackageBlob{Ranges: []v6.Range{{Version: v6.Version{Constraint: "< 1.30.9"}}}}}); err != nil {
		t.Fatal(err)
	}
	named("alpine", "CVE-2026-6", "apk", "haproxy", "3.2.1-r0")
	named("github", "CVE-2026-7", "npm", "nginx", "1.0.0")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := v6.NewReader(v6.Config{DBDirPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	db := &DB{reader: r}
	// Twice: the second answer comes from memory.
	for range 2 {
		got, err := db.Unranged([]string{"nginx", "varnish", "nginx"})
		if err != nil {
			t.Fatal(err)
		}
		var list []string
		for _, r := range got["nginx"] {
			list = append(list, fmt.Sprintf("%s %s %s", r.ID, r.Source, r.FixedIn))
			if r.FixState != findings.FixAvailable {
				t.Errorf("%s: fix state %q", r.ID, r.FixState)
			}
		}
		want := []string{"CVE-2026-1 Alpine 3 1.30.9-r0", "CVE-2026-1 Debian 3 1.30.6-8", "CVE-2026-2 Alpine 3 1.30.9-r0"}
		if !reflect.DeepEqual(list, want) || len(got) != 1 {
			t.Errorf("unranged %q of %d programs, want %q of nginx alone", list, len(got), want)
		}
	}
}
