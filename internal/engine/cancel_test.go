package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/source"
)

// A cancelled catalogue is an error, never an empty SBOM: Syft returns an
// empty one without an error when cancelled while cataloguing, which read as a
// host with no packages and no findings.
func TestCatalogCancelled(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := CatalogDir(ctx, dir, nil, "test"); !errors.Is(err, context.Canceled) {
		t.Errorf("CatalogDir: got %v, want context.Canceled", err)
	}
	if _, err := CatalogHost(ctx, dir, nil, "test", func(string) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("CatalogHost: got %v, want context.Canceled", err)
	}
}

// walkingSource stands for a directory Syft is still walking: its file
// resolver blocks until release is closed, as Syft's directory walk ignores
// the context, and holds the lock that Close takes, as Syft's does.
type walkingSource struct {
	mu      sync.Mutex
	release chan struct{}
}

func (s *walkingSource) ID() artifact.ID { return "walking" }
func (s *walkingSource) Describe() source.Description {
	return source.Description{ID: "walking", Name: "walking", Metadata: source.DirectoryMetadata{Path: "/"}}
}

func (s *walkingSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return nil
}

func (s *walkingSource) FileResolver(source.Scope) (file.Resolver, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	<-s.release
	return nil, errors.New("released")
}

// A catalogue returns as soon as ctx is cancelled, while Syft is still
// walking and holds the lock that closing the source needs.
func TestCatalogReturnsOnCancel(t *testing.T) {
	walk := &walkingSource{release: make(chan struct{})}
	defer close(walk.release)
	src := &syftSource{Source: walk}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			defer src.close(ctx)
			_, err := src.createSBOM(ctx, sbomConfig("test"))
			return err
		}()
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the catalogue did not return after the cancel")
	}
}
