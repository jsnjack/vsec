package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/jsnjack/secscan/internal/diagnostics"
)

// LayerCache keeps compressed layers by digest. A layer is downloaded into a
// temporary file, checked against its digest and renamed into place, so an
// interrupted download never leaves a broken layer; a layer that several images
// need at the same time is downloaded once.
type LayerCache struct {
	dir        string
	mu         sync.Mutex
	inFlight   map[string]*sync.Mutex
	downloaded atomic.Int64 // layers downloaded
	cached     atomic.Int64 // layers read from the cache
	bytes      atomic.Int64 // bytes downloaded
}

// NewLayerCache returns a cache in dir.
func NewLayerCache(dir string) *LayerCache {
	return &LayerCache{dir: dir, inFlight: map[string]*sync.Mutex{}}
}

// CacheStats counts what the cache did.
type CacheStats struct {
	Downloaded int
	FromCache  int
	Bytes      int64
}

// Stats returns the counts so far.
func (c *LayerCache) Stats() CacheStats {
	return CacheStats{Downloaded: int(c.downloaded.Load()), FromCache: int(c.cached.Load()), Bytes: c.bytes.Load()}
}

func (c *LayerCache) path(h v1.Hash) string {
	return filepath.Join(c.dir, h.Algorithm+"-"+h.Hex)
}

func (c *LayerCache) lock(key string) func() {
	c.mu.Lock()
	m, ok := c.inFlight[key]
	if !ok {
		m = &sync.Mutex{}
		c.inFlight[key] = m
	}
	c.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// fetch returns the cached file of layer l, downloading it first when missing.
// progress receives the bytes as they arrive.
func (c *LayerCache) fetch(l v1.Layer, progress func(int64)) (string, error) {
	digest, err := l.Digest()
	if err != nil {
		return "", fmt.Errorf("read layer digest: %w", err)
	}
	unlock := c.lock(digest.String())
	defer unlock()
	path := c.path(digest)
	now := time.Now()
	if err := os.Chtimes(path, now, now); err == nil {
		c.cached.Add(1)
		return path, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("touch cached layer %s: %w", digest, err)
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return "", fmt.Errorf("create layer cache: %w", err)
	}
	if err := c.download(l, digest, path, progress); err != nil {
		return "", err
	}
	c.downloaded.Add(1)
	return path, nil
}

func (c *LayerCache) download(l v1.Layer, digest v1.Hash, path string, progress func(int64)) error {
	rc, err := l.Compressed()
	if err != nil {
		return fmt.Errorf("download layer %s: %w", digest, err)
	}
	defer closeLogged(rc, "layer stream")
	tmp, err := os.CreateTemp(c.dir, ".download-*")
	if err != nil {
		return fmt.Errorf("create layer download file: %w", err)
	}
	keep := false
	defer func() {
		if keep {
			return
		}
		if err := os.Remove(tmp.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Log(context.Background(), diagnostics.TraceLevel, "remove partial layer", "path", tmp.Name(), "error", err)
		}
	}()
	h := sha256.New()
	w := io.MultiWriter(tmp, h, countingWriter{func(n int64) {
		c.bytes.Add(n)
		if progress != nil {
			progress(n)
		}
	}})
	if _, err := io.Copy(w, rc); err != nil {
		closeLogged(tmp, "partial layer")
		return fmt.Errorf("download layer %s: %w", digest, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write layer %s: %w", digest, err)
	}
	if digest.Algorithm == "sha256" {
		if got := hex.EncodeToString(h.Sum(nil)); got != digest.Hex {
			return fmt.Errorf("layer %s arrived with digest sha256:%s", digest, got)
		}
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("store layer %s: %w", digest, err)
	}
	keep = true
	return nil
}

// Prune removes layers not used for maxAge and leftovers of interrupted downloads.
func (c *LayerCache) Prune(maxAge time.Duration) (int, error) {
	entries, err := os.ReadDir(c.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("list layer cache: %w", err)
	}
	removed := 0
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			return removed, fmt.Errorf("inspect cached layer %s: %w", e.Name(), err)
		}
		stale := time.Since(info.ModTime()) > maxAge
		partial := strings.HasPrefix(e.Name(), ".download-") && time.Since(info.ModTime()) > time.Hour
		if !stale && !partial {
			continue
		}
		if err := os.Remove(filepath.Join(c.dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return removed, fmt.Errorf("remove cached layer %s: %w", e.Name(), err)
		}
		removed++
	}
	return removed, nil
}

type countingWriter struct{ add func(int64) }

func (w countingWriter) Write(p []byte) (int, error) {
	w.add(int64(len(p)))
	return len(p), nil
}

// cachedImage reads the layers of an image through the cache.
type cachedImage struct {
	v1.Image
	cache    *LayerCache
	progress func(int64)
}

func (i *cachedImage) Layers() ([]v1.Layer, error) {
	ls, err := i.Image.Layers()
	if err != nil {
		return nil, fmt.Errorf("list image layers: %w", err)
	}
	out := make([]v1.Layer, len(ls))
	for n, l := range ls {
		out[n] = &cachedLayer{Layer: l, image: i}
	}
	return out, nil
}

func (i *cachedImage) LayerByDigest(h v1.Hash) (v1.Layer, error) {
	l, err := i.Image.LayerByDigest(h)
	if err != nil {
		return nil, fmt.Errorf("find layer %s: %w", h, err)
	}
	return &cachedLayer{Layer: l, image: i}, nil
}

func (i *cachedImage) LayerByDiffID(h v1.Hash) (v1.Layer, error) {
	l, err := i.Image.LayerByDiffID(h)
	if err != nil {
		return nil, fmt.Errorf("find layer %s: %w", h, err)
	}
	return &cachedLayer{Layer: l, image: i}, nil
}

// cachedLayer keeps the remote layer's metadata and reads its content from the
// cached file.
type cachedLayer struct {
	v1.Layer
	image *cachedImage
}

func (l *cachedLayer) local() (v1.Layer, error) {
	path, err := l.image.cache.fetch(l.Layer, l.image.progress)
	if err != nil {
		return nil, err
	}
	layer, err := tarball.LayerFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("open cached layer %s: %w", path, err)
	}
	return layer, nil
}

func (l *cachedLayer) Compressed() (io.ReadCloser, error) {
	layer, err := l.local()
	if err != nil {
		return nil, err
	}
	rc, err := layer.Compressed()
	if err != nil {
		return nil, fmt.Errorf("read cached layer: %w", err)
	}
	return rc, nil
}

func (l *cachedLayer) Uncompressed() (io.ReadCloser, error) {
	layer, err := l.local()
	if err != nil {
		return nil, err
	}
	rc, err := layer.Uncompressed()
	if err != nil {
		return nil, fmt.Errorf("decompress cached layer: %w", err)
	}
	return rc, nil
}

func closeLogged(c io.Closer, what string) {
	if err := c.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close "+what, "error", err)
	}
}
