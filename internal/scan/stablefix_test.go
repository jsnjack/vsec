package scan

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/engine/enginetest"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/store"
)

// An advisory's pre-release is replaced by the lowest stable version its
// vulnerability does not affect, unless the installed version is a
// pre-release or no stable version has the fix.
func TestStableFixes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, r := range [][3]string{
		{"npm", "widget", `["2.6.3","3.0.0","3.0.1"]`},
		{"npm", "again", `["1.0.0","2.0.0","2.0.1","2.1.0"]`},
		{"npm", "canary", `["3.9.0"]`},
		{"python", "shop-lib", `["1.0","2.0.1"]`},
		{"go", "example.com/mod", `["v1.0.0","v1.2.0"]`},
	} {
		if _, err := st.DB().ExecContext(ctx, `INSERT INTO package_releases VALUES (?, ?, ?, '2026-12-22T00:00:00Z')`, r[0], r[1], r[2]); err != nil {
			t.Fatal(err)
		}
	}
	// The vulnerability of "again" came back in 2.0.0 and was fixed in 2.1.0.
	enginetest.WriteDB(t, engine.DBDir(dir),
		enginetest.Vuln{ID: "GHSA-again", Ecosystem: "npm", Package: "again", Fixed: "2.1.0"})
	db, err := engine.OpenDB(engine.DBDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	d := &Data{Grype: db, store: st}
	defer func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	}()
	released := time.Date(2024, 10, 25, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, ecosystem, pkg, installed, fixed, want string
	}{
		{"the stable release of the pre-release", "npm", "widget", "2.6.3", "3.0.0-alpha.0", "3.0.0"},
		{"a stable fix the advisory names", "npm", "widget", "2.6.3", "3.0.0-alpha.0, 2.6.4", "2.6.4"},
		{"a stable fix below the installed version is no way forward", "npm", "widget", "2.6.3", "1.0.5, 3.0.0-alpha.0", "1.0.5, 3.0.0"},
		{"the installed version is a pre-release", "npm", "widget", "3.0.0-alpha.0", "3.0.0-beta.1", "3.0.0-beta.1"},
		{"no stable version has the fix", "npm", "canary", "3.9.0", "4.0.0-canary.34", "4.0.0-canary.34"},
		{"vsec knows no versions", "npm", "unknown", "1.0.0", "2.0.0-rc.1", "2.0.0-rc.1"},
		{"stable versions that are affected again", "npm", "again", "1.0.0", "2.0.0-rc.1", "2.1.0"},
		{"python", "python", "Shop_Lib", "1.0", "2.0.0b2", "2.0.1"},
		{"go", "go", "example.com/mod", "v1.0.0", "v1.1.0-rc.1", "v1.2.0"},
		{"a stable fix alone", "npm", "widget", "2.6.0", "2.6.3", "2.6.3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			list := []findings.Finding{{Ecosystem: c.ecosystem, Package: c.pkg, Version: c.installed, ID: "GHSA-again", FixState: findings.FixAvailable, FixedIn: c.fixed, FixDate: released}}
			if err := d.stableFixes(ctx, list); err != nil {
				t.Fatal(err)
			}
			if list[0].FixedIn != c.want {
				t.Errorf("fixed in %q, want %q", list[0].FixedIn, c.want)
			}
		})
	}
}
