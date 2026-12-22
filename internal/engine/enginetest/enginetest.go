// Package enginetest writes small Grype databases, so that other packages'
// tests can run a whole scan without the network or the real database.
package enginetest

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	v6 "github.com/anchore/grype/grype/db/v6"
)

// Vuln is a GitHub advisory for the versions of a package below Fixed.
type Vuln struct {
	ID        string
	Ecosystem string // GitHub's name for it: python, npm, go
	Package   string
	Fixed     string
}

// WriteDB writes a database of vulns under root, where engine.OpenDB finds it.
func WriteDB(t *testing.T, root string, vulns ...Vuln) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(v6.ModelVersion))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	w, err := v6.NewWriter(v6.Config{DBDirPath: dir, CacheSizeKiB: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetDBMetadata(); err != nil {
		t.Fatal(err)
	}
	for _, v := range vulns {
		h := &v6.VulnerabilityHandle{Name: v.ID, Status: v6.VulnerabilityActive, ProviderID: "github",
			Provider: &v6.Provider{ID: "github", Version: "1", Processor: "test"}, BlobValue: &v6.VulnerabilityBlob{ID: v.ID}}
		if err := w.AddVulnerabilities(h); err != nil {
			t.Fatal(err)
		}
		if err := w.AddAffectedPackages(&v6.AffectedPackageHandle{VulnerabilityID: h.ID, Vulnerability: h,
			Package: &v6.Package{Ecosystem: v.Ecosystem, Name: v.Package},
			BlobValue: &v6.PackageBlob{Ranges: []v6.Range{{Version: v6.Version{Type: v.Ecosystem, Constraint: "< " + v.Fixed},
				Fix: &v6.Fix{Version: v.Fixed, State: v6.FixedStatus}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}
