package scan

import (
	"context"
	"errors"
	"sync"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/gitrepo"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
	"github.com/jsnjack/vsec/internal/store"
)

// readImage is one image read for a scan: its record, and its inventory when
// it could be read.
type readImage struct {
	rec      inventory.ReleaseImage
	manifest *inventory.Manifest
	stored   bool
}

// readImages reads images from their registries, 4 at a time, each with its
// own line in the display. An image the registry does not have is recorded as
// missing; any other error as the reason it could not be read.
func readImages(ctx context.Context, env *Env, specs []imageSpec) ([]readImage, error) {
	out := make([]readImage, len(specs))
	var mu sync.Mutex
	err := parallel(ctx, len(specs), func(i int) error {
		img := readOne(ctx, env, specs[i])
		mu.Lock()
		out[i] = img
		mu.Unlock()
		return nil
	})
	return out, err
}

func readOne(ctx context.Context, env *Env, spec imageSpec) readImage {
	task := env.Display.Task("image:"+spec.Ref, spec.Name)
	out := readImage{rec: inventory.ReleaseImage{Name: spec.Name, Ref: spec.Ref}}
	m, stored, err := fetchImage(ctx, env, spec.Ref, spec.Name, task)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		out.rec.Missing = "not found"
		task.Warn("not in the registry · "+spec.Ref, "", "ref", spec.Ref)
		return out
	case err != nil:
		out.rec.Missing = err.Error()
		task.Fail(err, fixFor(err))
		return out
	}
	out.rec.Digest, out.manifest, out.stored = m.Digest, m, stored
	text, fields := imageText(m, stored)
	task.Done(text, fields...)
	return out
}

// ReleasePolicyOf returns the priority settings of the saved release r: those
// its scan used, saved with it, or for a release saved before vsec saved
// them, those ReleasePolicy rebuilds.
func ReleasePolicyOf(ctx context.Context, cfg *config.Config, cacheDir, dir string, r *store.Release) (findings.Policy, error) {
	if r.Policy != nil {
		return *r.Policy, nil
	}
	return ReleasePolicy(ctx, cfg, cacheDir, dir, r.Product, r.Commit)
}

// ReleasePolicy rebuilds the priority settings of a saved release without
// scanning it: the user config's for the product, with the product's
// .vsec.toml at the release commit on top, as the scan read them. The file is
// read from vsec's cache clone of the product's remote when it holds the
// commit, or else from the clone around dir.
func ReleasePolicy(ctx context.Context, cfg *config.Config, cacheDir, dir, product, commit string) (findings.Policy, error) {
	policy := cfg.Resolve(&config.ProductFile{Product: product}, "").Policy
	if commit == "" {
		return policy, nil // a release of images and files only
	}
	repo, origin := "", ""
	if up, ok := cfg.Products[product]; ok && up.Remote != "" && cacheDir != "" {
		clone := gitrepo.CloneDir(cacheDir, config.NormalizeRemote(up.Remote))
		if c, err := gitrepo.Commit(ctx, clone, commit); err == nil && c != "" {
			repo, origin = clone, up.Remote
		}
	}
	if repo == "" {
		top, err := gitrepo.Top(ctx, dir)
		if err != nil {
			return policy, nil // not in a clone: the user config alone
		}
		repo, origin = top, gitrepo.Origin(ctx, top)
	}
	data, ok, err := gitrepo.Show(ctx, repo, commit, config.RepoFile)
	if err != nil || !ok {
		return policy, err
	}
	pf, err := config.ParseProductFile(data, config.RepoFile+" at "+commit[:min(7, len(commit))])
	if err != nil {
		return policy, err
	}
	if pf.Product != "" && pf.Product != product {
		return policy, nil // a clone of another product
	}
	// The release scan named the product itself, so a .vsec.toml without a
	// product key applied too.
	pf.Product = product
	return cfg.Resolve(pf, origin).Policy, nil
}
