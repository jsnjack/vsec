package engine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/store"
)

// OpenSSL fixed CVE-2026-107494 in 3.5.10, and Fedora 46 named it in its
// openssl 4.0.4 update while Fedora 44 still shipped 3.5.9: Fedora's data
// names no fix for Fedora 44, and Grype's CLI and Trivy report nothing.
// Unfixed reports it open from NVD's records in Grype's database, and not
// for 3.5.10.
func TestIntegrationUnfixed(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := fedora.Migrate(ctx, st.DataDB()); err != nil {
		t.Fatal(err)
	}
	const id = "CVE-2026-107494"
	for _, q := range []string{
		`INSERT INTO fedora_updates VALUES ('FEDORA-2026-a1', 46, 'security', 'high', '2026-12-01T01:00:00Z', '', 'openssl-4.0.4-1.fc46', '', '', '[]', '{}', '')`,
		`INSERT INTO fedora_builds VALUES ('FEDORA-2026-a1', 'openssl-4.0.4-1.fc46', 'openssl', 1, '4.0.4', '1.fc46')`,
		`INSERT INTO fedora_cves VALUES ('FEDORA-2026-a1', 'openssl-4.0.4-1.fc46', '` + id + `')`,
	} {
		if _, err := st.DataDB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	one := 1
	for _, c := range []struct {
		version string
		open    bool
	}{{"3.5.9-1.fc44", true}, {"3.5.10-1.fc44", false}} {
		pkgs := []inventory.Package{{Ecosystem: inventory.RPM, Name: "openssl-libs", Version: c.version, Epoch: &one, SourceRPM: "openssl-" + c.version + ".src.rpm"}}
		got, err := fedora.NewMatcher(st).Unfixed(ctx, 44, pkgs, "web", nil, db)
		if err != nil {
			t.Fatal(err)
		}
		var found *findings.Finding
		for i, f := range got.Findings {
			if f.ID == id {
				found = &got.Findings[i]
			}
		}
		if c.open != (found != nil) {
			t.Errorf("openssl %s: %s open = %v, want %v", c.version, id, found != nil, c.open)
			continue
		}
		if found != nil && (found.FixedUpstream != "3.5.10" || found.NoDistroFix == "") {
			t.Errorf("openssl %s: fixed upstream %q, evidence %q", c.version, found.FixedUpstream, found.NoDistroFix)
		}
		named := false
		for _, r := range got.Records {
			named = named || r.ID == id
		}
		if !named {
			t.Errorf("openssl %s: no record of %s for vsec explain", c.version, id)
		}
	}
}
