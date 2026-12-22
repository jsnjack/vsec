package scan

import (
	"context"
	"sync"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/target"
)

// Comparison scans the two sides of vsec diff the same way, so that every
// difference is in what they contain and none in how they were read.
//
// A directory scan reads the base images its Containerfiles and compose
// files pull, and a scan of REPO@REF does not. Beside a directory, a
// repository's base images are therefore read too: without them every
// vulnerability of a base image was new in the directory. They are read
// rather than left out on both sides, because a branch that changes a FROM
// line changes what the product ships.
//
// Each image reference is resolved once for both sides, so a tag that moves
// between the two scans is no difference either, and one the registry
// refuses is missing on both.
type Comparison struct {
	repoBases bool // read the base images of REPO@REF
	mu        sync.Mutex
	images    map[string]baseRead
}

// baseRead is what reading a base image gave.
type baseRead struct {
	manifest *inventory.Manifest
	stored   bool
	err      error
}

// NewComparison prepares the comparison of a and b.
func NewComparison(a, b target.Target) *Comparison {
	return &Comparison{repoBases: a.Kind == target.Directory || b.Kind == target.Directory, images: map[string]baseRead{}}
}

// Run scans one side, as the package's Run does.
func (c *Comparison) Run(ctx context.Context, env *Env, d *Data, t target.Target) (*Outcome, error) {
	return run(ctx, env, d, t, c)
}

// readsRepoBases reports whether a scan of REPO@REF reads the base images its
// files pull: only as a side compared with a directory. c is nil outside a
// comparison.
func (c *Comparison) readsRepoBases() bool { return c != nil && c.repoBases }

// baseImage reads the base image ref, or returns what the other side of the
// comparison got for it.
func (c *Comparison) baseImage(ctx context.Context, env *Env, ref string, task *display.Task) (*inventory.Manifest, bool, error) {
	if c == nil {
		return fetchImage(ctx, env, ref, ref, task)
	}
	c.mu.Lock()
	r, ok := c.images[ref]
	c.mu.Unlock()
	if !ok {
		r.manifest, r.stored, r.err = fetchImage(ctx, env, ref, ref, task)
		c.mu.Lock()
		c.images[ref] = r
		c.mu.Unlock()
	}
	return r.manifest, r.stored, r.err
}
