package engine

import (
	"encoding/json"
	"slices"
	"sync"

	"github.com/anchore/syft/syft/cpe"
	"gorm.io/gorm"

	v6 "github.com/anchore/grype/grype/db/v6"
)

// cachedReader answers Grype's package and CPE queries from memory after
// the first time, for the life of one command. The images of a release share
// a base, so its 24 images held 4,701 packages but 883 distinct ones, and
// Grype queried SQLite for each of the 4,701. Grype opens SQLite with a
// shared page cache that serializes the queries of all workers: they spent
// 9.6 of 17 seconds of CPU there while one core worked. Only the queries are
// cached; Grype's matchers, filters and ignore rules run for every package.
type cachedReader struct {
	v6.Reader
	mu      sync.Mutex
	entries map[string]*cacheEntry
}

// cacheEntry holds one query's answer. once makes the workers that ask
// the same query at the same time wait for the first instead of all
// querying.
type cacheEntry struct {
	once        sync.Once
	affected    []v6.AffectedPackageHandle
	unaffected  []v6.UnaffectedPackageHandle
	affectedCPE []v6.AffectedCPEHandle
	unaffCPE    []v6.UnaffectedCPEHandle
	err         error
}

func newCachedReader(r v6.Reader) *cachedReader {
	return &cachedReader{Reader: r, entries: map[string]*cacheEntry{}}
}

// GetDB passes Grype's own reader through: Grype fills in a handle's
// references with it, by a type assertion that the embedded interface
// would hide.
func (c *cachedReader) GetDB() *gorm.DB {
	return c.Reader.(interface{ GetDB() *gorm.DB }).GetDB()
}

// entry returns the cache entry of a query: its kind and its arguments,
// which are plain data. ok is false when they cannot be written as JSON,
// and the query is then not cached.
func (c *cachedReader) entry(kind string, args ...any) (*cacheEntry, bool) {
	key, err := json.Marshal(args)
	if err != nil {
		return nil, false
	}
	k := kind + "\x00" + string(key)
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[k]
	if e == nil {
		e = &cacheEntry{}
		c.entries[k] = e
	}
	return e, true
}

// The handles are returned as copies: Grype fills in their references,
// and each caller fills its own. The values they point to, such as a
// preloaded blob, are only read.

func (c *cachedReader) GetAffectedPackages(p *v6.PackageSpecifier, cfg *v6.GetPackageOptions) ([]v6.AffectedPackageHandle, error) {
	e, ok := c.entry("affected", p, cfg)
	if !ok {
		return c.Reader.GetAffectedPackages(p, cfg)
	}
	e.once.Do(func() { e.affected, e.err = c.Reader.GetAffectedPackages(p, cfg) })
	return slices.Clone(e.affected), e.err
}

func (c *cachedReader) GetUnaffectedPackages(p *v6.PackageSpecifier, cfg *v6.GetPackageOptions) ([]v6.UnaffectedPackageHandle, error) {
	e, ok := c.entry("unaffected", p, cfg)
	if !ok {
		return c.Reader.GetUnaffectedPackages(p, cfg)
	}
	e.once.Do(func() { e.unaffected, e.err = c.Reader.GetUnaffectedPackages(p, cfg) })
	return slices.Clone(e.unaffected), e.err
}

func (c *cachedReader) GetAffectedCPEs(a *cpe.Attributes, cfg *v6.GetCPEOptions) ([]v6.AffectedCPEHandle, error) {
	e, ok := c.entry("affected-cpe", a, cfg)
	if !ok {
		return c.Reader.GetAffectedCPEs(a, cfg)
	}
	e.once.Do(func() { e.affectedCPE, e.err = c.Reader.GetAffectedCPEs(a, cfg) })
	return slices.Clone(e.affectedCPE), e.err
}

func (c *cachedReader) GetUnaffectedCPEs(a *cpe.Attributes, cfg *v6.GetCPEOptions) ([]v6.UnaffectedCPEHandle, error) {
	e, ok := c.entry("unaffected-cpe", a, cfg)
	if !ok {
		return c.Reader.GetUnaffectedCPEs(a, cfg)
	}
	e.once.Do(func() { e.unaffCPE, e.err = c.Reader.GetUnaffectedCPEs(a, cfg) })
	return slices.Clone(e.unaffCPE), e.err
}
