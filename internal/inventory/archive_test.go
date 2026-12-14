package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchive(t *testing.T) {
	ctx := context.Background()
	a := NewArchive(t.TempDir())
	digest := "sha256:" + strings.Repeat("a", 64)
	files := map[string][]byte{SBOMFile: []byte(`{"artifacts":[]}`), "go/00-worker.extract": []byte("x")}
	m, err := a.SaveImage(ctx, Manifest{Digest: digest, Refs: []string{"r/worker:c"}, Distro: Distro{ID: "fedora", Version: "44"}}, files)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "image:"+digest || len(m.Files) != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	t.Run("saved inventory is never overwritten", func(t *testing.T) {
		again, err := a.SaveImage(ctx, Manifest{Digest: digest, Refs: []string{"other"}}, map[string][]byte{SBOMFile: []byte("{}")})
		if err != nil {
			t.Fatal(err)
		}
		if len(again.Refs) != 1 || again.Refs[0] != "r/worker:c" {
			t.Errorf("second save replaced the inventory: %+v", again)
		}
	})
	t.Run("read by id checks hashes", func(t *testing.T) {
		got, err := a.Read(m.ID)
		if err != nil || got == nil {
			t.Fatalf("Read = %v, %v", got, err)
		}
		data, err := got.File(SBOMFile)
		if err != nil || string(data) != `{"artifacts":[]}` {
			t.Errorf("File = %q, %v", data, err)
		}
		if ex := got.Extracts(); len(ex) != 1 || ex[0] != "go/00-worker.extract" {
			t.Errorf("Extracts = %v", ex)
		}
		if err := os.WriteFile(filepath.Join(got.Dir, SBOMFile), []byte("changed"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := got.File(SBOMFile); err == nil || !strings.Contains(err.Error(), "changed") {
			t.Errorf("File after tampering = %v, want hash error", err)
		}
	})
	t.Run("test-only entries without an ecosystem are Go", func(t *testing.T) {
		ref := ModuleRef{File: "/app/go.mod", Module: "github.com/stretchr/testify", Version: "v1.8.4"}
		npm := ModuleRef{File: "/package-lock.json", Ecosystem: NPM, Module: "glob", Version: "13.0.6"}
		if _, err := a.SaveSource(ctx, Manifest{Product: "product-b", Commit: "abc", TestOnly: []ModuleRef{ref, npm}}, map[string][]byte{SBOMFile: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
		got, err := a.Source("product-b", "abc")
		if err != nil || got == nil {
			t.Fatalf("Source = %v, %v", got, err)
		}
		ref.Ecosystem = Go
		if len(got.TestOnly) != 2 || got.TestOnly[0] != ref || got.TestOnly[1] != npm {
			t.Errorf("TestOnly = %+v, want %+v and %+v", got.TestOnly, ref, npm)
		}
	})
	t.Run("a cancelled scan saves nothing", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := a.SaveSource(cancelled, Manifest{Product: "product-c", Commit: "abc"}, map[string][]byte{SBOMFile: []byte("{}")}); !errors.Is(err, context.Canceled) {
			t.Errorf("SaveSource error = %v, want context.Canceled", err)
		}
		if _, err := os.Stat(filepath.Join(a.Dir(), "product-c")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the archive holds product-c: %v", err)
		}
	})
	t.Run("missing inventory is nil", func(t *testing.T) {
		got, err := a.Source("product-a", "abc")
		if err != nil || got != nil {
			t.Errorf("Source = %v, %v", got, err)
		}
	})
	t.Run("release keeps its commit", func(t *testing.T) {
		r := ReleaseRecord{Product: "product-a", Release: "v1", Commit: "abc", Images: []ReleaseImage{{Name: "worker", Missing: "not found"}}}
		if err := a.SaveRelease(r); err != nil {
			t.Fatal(err)
		}
		r.Commit = "def"
		if err := a.SaveRelease(r); err == nil {
			t.Error("a moved tag was accepted")
		}
		r.Commit = "abc"
		r.Images[0] = ReleaseImage{Name: "worker", Digest: digest}
		if err := a.SaveRelease(r); err != nil {
			t.Fatal(err)
		}
		got, err := a.Release("product-a", "v1")
		if err != nil || got.Images[0].Digest != digest {
			t.Errorf("Release = %+v, %v; want the image filled in", got, err)
		}
	})
}

// A file a later vsec takes is added once to a saved inventory and listed
// in its manifest with its hash; a second add keeps the first.
func TestArchiveAddFile(t *testing.T) {
	ctx := context.Background()
	a := NewArchive(t.TempDir())
	digest := "sha256:" + strings.Repeat("b", 64)
	m, err := a.SaveImage(ctx, Manifest{Digest: digest, Refs: []string{"r/web:1"}}, map[string][]byte{SBOMFile: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	m.Location = "web"
	added, err := a.AddFile(ctx, m, ThirdPartyFile, []byte(`{"rpms":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !added.Has(ThirdPartyFile) || added.Location != "web" {
		t.Errorf("manifest after AddFile = %+v", added)
	}
	read, err := a.Image(digest)
	if err != nil || read == nil {
		t.Fatalf("Image = %v, %v", read, err)
	}
	if data, err := read.File(ThirdPartyFile); err != nil || string(data) != `{"rpms":[]}` {
		t.Errorf("File = %q, %v", data, err)
	}
	if data, err := read.File(SBOMFile); err != nil || string(data) != "{}" {
		t.Errorf("SBOM after AddFile = %q, %v", data, err)
	}
	again, err := a.AddFile(ctx, read, ThirdPartyFile, []byte("other"))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := again.File(ThirdPartyFile); err != nil || string(data) != `{"rpms":[]}` {
		t.Errorf("second AddFile replaced the file: %q, %v", data, err)
	}
	entries, err := os.ReadDir(read.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".new-") {
			t.Errorf("temporary file %s left behind", e.Name())
		}
	}
}
