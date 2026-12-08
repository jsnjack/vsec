package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// countingLayer counts how often its content is read.
type countingLayer struct {
	v1.Layer
	mu    sync.Mutex
	reads int
}

func (l *countingLayer) Compressed() (io.ReadCloser, error) {
	l.mu.Lock()
	l.reads++
	l.mu.Unlock()
	// Slow enough that concurrent fetches overlap.
	time.Sleep(20 * time.Millisecond)
	return l.Layer.Compressed()
}

// corruptLayer claims a digest its content does not have.
type corruptLayer struct{ v1.Layer }

func (l corruptLayer) Digest() (v1.Hash, error) {
	sum := sha256.Sum256([]byte("something else"))
	return v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}, nil
}

func TestFetchOnce(t *testing.T) {
	base, err := random.Layer(4096, types.DockerLayer)
	if err != nil {
		t.Fatal(err)
	}
	layer := &countingLayer{Layer: base}
	c := NewLayerCache(t.TempDir())
	var wg sync.WaitGroup
	paths := make([]string, 8)
	errs := make([]error, 8)
	for i := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			paths[i], errs[i] = c.fetch(layer, nil)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
		if paths[i] != paths[0] {
			t.Fatalf("fetch %d gave %s, others %s", i, paths[i], paths[0])
		}
	}
	if layer.reads != 1 {
		t.Errorf("layer downloaded %d times, want once", layer.reads)
	}
	stats := c.Stats()
	if stats.Downloaded != 1 || stats.FromCache != 7 {
		t.Errorf("stats %+v, want 1 downloaded and 7 from the cache", stats)
	}
	got, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	rc, err := base.Compressed()
	if err != nil {
		t.Fatal(err)
	}
	want, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("cached layer differs from the layer")
	}
	if int(stats.Bytes) != len(want) {
		t.Errorf("counted %d bytes, want %d", stats.Bytes, len(want))
	}
}

func TestFetchRejectsWrongDigest(t *testing.T) {
	base, err := random.Layer(1024, types.DockerLayer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	c := NewLayerCache(dir)
	if _, err := c.fetch(corruptLayer{base}, nil); err == nil || !strings.Contains(err.Error(), "arrived with digest") {
		t.Fatalf("fetch error %v, want a digest mismatch", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("cache keeps %d files after a failed download", len(entries))
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-30 * 24 * time.Hour)
	files := map[string]time.Time{
		"sha256-old":          old,
		"sha256-new":          time.Now(),
		".download-stale":     time.Now().Add(-2 * time.Hour),
		".download-in-flight": time.Now(),
	}
	for name, mod := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := NewLayerCache(dir).Prune(14 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Errorf("removed %d, want 2", removed)
	}
	for name, keep := range map[string]bool{"sha256-old": false, "sha256-new": true, ".download-stale": false, ".download-in-flight": true} {
		_, err := os.Stat(filepath.Join(dir, name))
		if exists := err == nil; exists != keep {
			t.Errorf("%s exists = %v, want %v", name, exists, keep)
		}
	}
	if n, err := NewLayerCache(filepath.Join(dir, "missing")).Prune(time.Hour); err != nil || n != 0 {
		t.Errorf("prune of a missing cache = %d, %v", n, err)
	}
}
