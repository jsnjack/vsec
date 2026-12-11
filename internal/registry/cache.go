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
	"github.com/google/go-containerregistry/pkg/v1/partial"

	"github.com/jsnjack/vsec/internal/diagnostics"
)

// LayerCache keeps compressed layers by digest. A layer is downloaded into a
// temporary file, checked against its digest, synced and renamed into place,
// so an interrupted download never leaves a broken layer; a layer that several
// images need at the same time is downloaded once. A cached layer is checked
// against its digest again whenever it is read, and downloaded again when it
// does not match.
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
	var damaged *digestMismatch
	switch err := verify(path, digest); {
	case err == nil:
		now := time.Now()
		if err := os.Chtimes(path, now, now); err != nil {
			return "", fmt.Errorf("touch cached layer %s: %w", digest, err)
		}
		c.cached.Add(1)
		return path, nil
	case errors.As(err, &damaged):
		slog.Warn("cached layer does not match its digest; downloading it again", "layer", digest, "path", path, "error", err)
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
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
	// Without the sync, a crash soon after the rename can leave an empty
	// file under the layer's name.
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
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

// digestMismatch is a cached layer whose content does not have its digest.
type digestMismatch struct {
	want v1.Hash
	got  string
}

func (e *digestMismatch) Error() string {
	return fmt.Sprintf("cached layer %s has digest sha256:%s", e.want, e.got)
}

// verify checks the cached file of a layer against the layer's digest. A
// digest other than SHA-256 cannot be checked, and the file only has to
// exist, as a download is not checked either.
func verify(path string, digest v1.Hash) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return fmt.Errorf("open cached layer %s: %w", digest, err)
	}
	defer closeLogged(f, "cached layer")
	if digest.Algorithm != "sha256" {
		return nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("read cached layer %s: %w", digest, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != digest.Hex {
		return &digestMismatch{want: digest, got: got}
	}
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

// cachedLayer keeps the remote layer's metadata, such as its digest and diff
// id from the manifest and config, and reads its content from the cached
// file.
type cachedLayer struct {
	v1.Layer
	image *cachedImage
}

// Compressed opens the cached file, which fetch has checked against the
// layer's digest.
func (l *cachedLayer) Compressed() (io.ReadCloser, error) {
	path, err := l.image.cache.fetch(l.Layer, l.image.progress)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open cached layer: %w", err)
	}
	return f, nil
}

// Uncompressed decompresses the cached file, gzip or zstd as its first bytes
// say. It neither hashes the file again nor computes the diff id.
func (l *cachedLayer) Uncompressed() (io.ReadCloser, error) {
	layer, err := partial.CompressedToLayer(l)
	if err != nil {
		return nil, fmt.Errorf("open cached layer: %w", err)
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
