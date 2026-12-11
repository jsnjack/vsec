package scan

import (
	"context"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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

// Rescan lists in the store the inventories of the archive the store lacks,
// as a scan stopped between the two writes leaves them, and reports those it
// cannot read.
func TestIndexArchive(t *testing.T) {
	ctx := context.Background()
	env := testEnv(t)
	indexed := savedSBOM(t, env, "shop.cdx.json")
	sbom := map[string][]byte{inventory.SBOMFile: []byte("{}")}
	image, err := env.Archive.SaveImage(ctx, inventory.Manifest{Digest: "sha256:aa", Location: "web"}, sbom)
	if err != nil {
		t.Fatal(err)
	}
	source, err := env.Archive.SaveSource(ctx, inventory.Manifest{Product: "shop", Commit: "abc", Location: "source"}, sbom)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(env.Archive.Dir(), "images", ".new-1", inventory.ManifestFile), `{"id":"image:sha256:bb"}`)
	writeFile(t, filepath.Join(env.Archive.Dir(), "images", "sha256-cc", inventory.ManifestFile), `{"id":`)
	invs, err := env.Store.Inventories(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, failures, err := indexArchive(ctx, env, invs)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(list []store.Inventory) []string {
		var out []string
		for _, inv := range list {
			out = append(out, inv.ID)
		}
		slices.Sort(out)
		return out
	}
	want := []string{indexed.ID, image.ID, source.ID}
	slices.Sort(want)
	if !reflect.DeepEqual(ids(got), want) {
		t.Errorf("inventories %v, want %v", ids(got), want)
	}
	stored, err := env.Store.Inventories(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ids(stored), want) {
		t.Errorf("store lists %v, want %v", ids(stored), want)
	}
	if len(failures) != 1 || !strings.Contains(failures[0], "sha256-cc") {
		t.Errorf("failures %q, want the unreadable manifest", failures)
	}
	if again, failures, err := indexArchive(ctx, env, stored); err != nil || len(again) != len(stored) || len(failures) != 1 {
		t.Errorf("second run: %d inventories, %q, %v; want the same list", len(again), failures, err)
	}
}
