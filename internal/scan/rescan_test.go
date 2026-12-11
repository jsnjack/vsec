package scan

import (
	"context"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"
)

// testEnv returns an environment with an empty store and archive in a
// temporary directory.
func testEnv(t *testing.T) *Env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "vsec.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	return &Env{Config: &config.Config{}, Archive: inventory.NewArchive(filepath.Join(dir, "archive")), Store: st, Display: display.New(io.Discard)}
}

// savedSBOM saves an SBOM file as an artifact inventory, as --as does.
func savedSBOM(t *testing.T, env *Env, name string) *inventory.Manifest {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	writeFile(t, path, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
		`{"type":"library","bom-ref":"a","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}`)
	m, err := artifactPart(context.Background(), env, target.Target{Kind: target.SBOM, Input: path})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A rescan matches an inventory under the name the last scan recorded, not
// under the name in its manifest, which the scan that saved it gave.
func TestRescanManifest(t *testing.T) {
	ctx := context.Background()
	env := testEnv(t)
	m := savedSBOM(t, env, "shop.cdx.json")
	got, err := rescanManifest(ctx, env, m.ID)
	if err != nil || got.Location != "shop.cdx.json" {
		t.Fatalf("location before any finding = %q, %v; want the manifest's", got.Location, err)
	}
	snap := &store.Snapshot{Time: time.Now()}
	if err := env.Store.RecordSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	f := findings.Finding{Inventory: m.ID, Location: "shop", Ecosystem: inventory.NPM, Package: "lodash", Version: "4.17.20", ID: "CVE-1"}
	if _, err := env.Store.RecordFindings(ctx, m.ID, snap, []findings.Finding{f}); err != nil {
		t.Fatal(err)
	}
	if got, err = rescanManifest(ctx, env, m.ID); err != nil || got.Location != "shop" {
		t.Errorf("location = %q, %v; want shop, as the last scan named it", got.Location, err)
	}
}
