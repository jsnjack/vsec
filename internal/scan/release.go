package scan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/secscan/internal/config"
	"github.com/jsnjack/secscan/internal/datasync"
	"github.com/jsnjack/secscan/internal/display"
	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/gitrepo"
	"github.com/jsnjack/secscan/internal/inventory"
	"github.com/jsnjack/secscan/internal/registry"
	"github.com/jsnjack/secscan/internal/store"
)

// IsTag reports whether tag is a tag of the git repository at cwd; outside a
// repository nothing is a tag.
func IsTag(cwd string) func(ctx context.Context, tag string) (bool, error) {
	return func(ctx context.Context, tag string) (bool, error) {
		top, err := gitrepo.Top(ctx, cwd)
		if errors.Is(err, gitrepo.ErrNotRepository) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		commit, err := gitrepo.TagCommit(ctx, top, tag)
		return commit != "", err
	}
}

// releasePlan is what a release tag resolves to before anything is fetched.
type releasePlan struct {
	top     string
	tag     string
	commit  string
	product config.Product
	names   []string
	old     *inventory.ReleaseRecord
}

// planRelease resolves a tag to its commit, the product settings at that commit
// and the image names the release ships.
func planRelease(ctx context.Context, env *Env, tag string) (*releasePlan, error) {
	top, err := gitrepo.Top(ctx, env.Cwd)
	if err != nil {
		return nil, err
	}
	commit, err := gitrepo.TagCommit(ctx, top, tag)
	if err != nil {
		return nil, err
	}
	if commit == "" {
		return nil, datasync.WithFix(fmt.Errorf("tag %s not found", tag), "run git fetch --tags")
	}
	p := &releasePlan{top: top, tag: tag, commit: commit}
	data, ok, err := gitrepo.Show(ctx, top, commit, config.RepoFile)
	if err != nil {
		return nil, err
	}
	var pf *config.ProductFile
	if ok {
		if pf, err = config.ParseProductFile(data, config.RepoFile+" at "+tag); err != nil {
			return nil, err
		}
	}
	p.product = env.Config.Resolve(pf, gitrepo.Origin(ctx, top))
	if p.product.Name == "" {
		return nil, datasync.WithFix(fmt.Errorf("no product settings for this repository at %s", tag),
			"add product = \"<name>\" to .secscan.toml, or a [products.<name>] section with this remote to "+userConfigName(env))
	}
	if p.old, err = env.Archive.Release(p.product.Name, tag); err != nil {
		return nil, err
	}
	if p.old != nil && p.old.Commit != commit {
		return nil, fmt.Errorf("release %s %s was saved at commit %s, the tag now points to %s", p.product.Name, tag, p.old.Commit[:7], commit[:7])
	}
	if p.product.ImagesFile == "" {
		return p, nil
	}
	data, ok, err = gitrepo.Show(ctx, top, commit, p.product.ImagesFile)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("images file %s not found at %s", p.product.ImagesFile, tag)
	}
	p.names = imageNames(data)
	if len(p.names) > 0 && p.product.ImageRef == "" {
		return nil, datasync.WithFix(fmt.Errorf("product %s lists images but has no image_ref", p.product.Name), "set image_ref in .secscan.toml")
	}
	return p, nil
}

func userConfigName(env *Env) string {
	if env.Config.Path != "" {
		return tildePath(env.Config.Path)
	}
	return "the user config"
}

// imageNames reads an images file: one name per line, blank lines and # comments
// skipped, duplicates dropped.
func imageNames(data []byte) []string {
	var names []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line != "" {
			names = append(names, line)
		}
	}
	seen := map[string]bool{}
	out := names[:0]
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// releaseImage is the outcome of reading one image of a release.
type releaseImage struct {
	rec      inventory.ReleaseImage
	manifest *inventory.Manifest
	stored   bool
}

// scanRelease scans a release: its images from the registry, 4 at a time, and
// its source at the release commit; then it matches and saves them all.
func scanRelease(ctx context.Context, env *Env, d *Data, tag string) (*Outcome, error) {
	task := env.Display.Task("release", "Release "+tag)
	p, err := planRelease(ctx, env, tag)
	if err != nil {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	out := &Outcome{
		Title:   p.product.Name + " " + tag,
		Details: []string{"commit " + p.commit[:7], display.Plural(len(p.names), "images")},
		Unit:    "locations",
		Saved:   true,
		Policy:  p.product.Policy,
	}
	task.Progress(0, len(p.names), "images")

	var srcManifest *inventory.Manifest
	var srcErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srcManifest, srcErr = releaseSource(ctx, env, d, p, out)
	}()

	images := make([]releaseImage, len(p.names))
	var mu sync.Mutex
	finished := 0
	err = parallel(ctx, len(p.names), func(i int) error {
		images[i] = readReleaseImage(ctx, env, p, p.names[i])
		mu.Lock()
		finished++
		task.Progress(finished, len(p.names), "images")
		mu.Unlock()
		return nil
	})
	wg.Wait()
	if err != nil {
		task.Fail(err, "")
		return nil, err
	}
	if srcErr != nil {
		task.Fail(srcErr, fixOf(srcErr))
		return nil, srcErr
	}
	if err := ctx.Err(); err != nil {
		task.Fail(err, "")
		return nil, err
	}

	rec := inventory.ReleaseRecord{Product: p.product.Name, Release: tag, Commit: p.commit, Scanned: time.Now().UTC(), Source: srcManifest.ID}
	row := store.Release{Product: p.product.Name, Release: tag, Commit: p.commit, Scanned: rec.Scanned, Inventories: map[string]string{"source": srcManifest.ID}}
	manifests := []*inventory.Manifest{srcManifest}
	seen := map[string]bool{}
	stored, missing, failed := 0, 0, 0
	for _, img := range images {
		rec.Images = append(rec.Images, img.rec)
		switch {
		case img.manifest != nil:
			row.Inventories[img.rec.Name] = img.manifest.ID
			if img.stored {
				stored++
			}
			if !seen[img.manifest.ID] {
				seen[img.manifest.ID] = true
				manifests = append(manifests, img.manifest)
			}
		case img.rec.Missing == "not found":
			missing++
			out.warn(fmt.Sprintf("image %s (%s) is no longer in the registry; the release is saved without it", img.rec.Name, img.rec.Ref))
		default:
			failed++
			out.Failures = append(out.Failures, fmt.Sprintf("image %s: %s", img.rec.Name, img.rec.Missing))
		}
	}
	text := fmt.Sprintf("commit %s · %s · %d already stored", p.commit[:7], display.Plural(len(p.names), "images"), stored)
	fields := []any{"product", p.product.Name, "commit", p.commit, "images", len(p.names), "stored", stored}
	if missing > 0 {
		text += fmt.Sprintf(" · %d missing", missing)
		fields = append(fields, "missing", missing)
	}
	if failed > 0 {
		text += fmt.Sprintf(" · %d failed", failed)
		fields = append(fields, "failed", failed)
		task.Warn(text, "", fields...)
	} else {
		task.Done(text, fields...)
	}

	if err := matchSaved(ctx, env, d, manifests, out); err != nil {
		return nil, err
	}
	if err := env.Archive.SaveRelease(rec); err != nil {
		return nil, err
	}
	if err := env.Store.SaveRelease(ctx, row); err != nil {
		return nil, err
	}
	if missing+failed > 0 {
		out.Details = append(out.Details, display.Plural(missing+failed, "images")+" not read")
	}
	out.Details = append(out.Details, "saved")
	return out, nil
}

// readReleaseImage reads one image of a release. A digest recorded by an earlier
// scan of the release is used without contacting the registry.
func readReleaseImage(ctx context.Context, env *Env, p *releasePlan, name string) releaseImage {
	task := env.Display.Task("image:"+name, name)
	ref, err := p.product.Ref(name, p.commit, p.tag)
	if err != nil {
		task.Fail(err, "")
		return releaseImage{rec: inventory.ReleaseImage{Name: name, Missing: err.Error()}}
	}
	out := releaseImage{rec: inventory.ReleaseImage{Name: name, Ref: ref}}
	if p.old != nil {
		for _, img := range p.old.Images {
			if img.Name != name || img.Digest == "" {
				continue
			}
			m, err := env.Archive.Image(img.Digest)
			if err != nil {
				task.Fail(err, "")
				out.rec.Missing = err.Error()
				return out
			}
			if m != nil {
				out.rec.Digest, out.manifest, out.stored = m.Digest, m, true
				text, fields := imageText(m, true)
				task.Done(text, fields...)
				return out
			}
		}
	}
	m, stored, err := fetchImage(ctx, env, ref, name, task)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		out.rec.Missing = "not found"
		task.Warn("not in the registry · "+ref, "", "ref", ref)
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

// releaseSource returns the source inventory of the release commit, taking it
// from git archive when the archive does not hold it yet.
func releaseSource(ctx context.Context, env *Env, d *Data, p *releasePlan, out *Outcome) (*inventory.Manifest, error) {
	task := env.Display.Task("source", "Source")
	m, err := env.Archive.Source(p.product.Name, p.commit)
	if err != nil {
		task.Fail(err, "")
		return nil, err
	}
	if m != nil {
		task.Done("already stored", "commit", p.commit, "stored", true)
		return m, nil
	}
	task.Status("git archive")
	dir, err := os.MkdirTemp("", "secscan-src-")
	if err != nil {
		task.Fail(err, "")
		return nil, fmt.Errorf("create source directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			traceErr("remove source tree", err)
		}
	}()
	if err := gitrepo.Archive(ctx, p.top, p.commit, dir); err != nil {
		task.Fail(err, "")
		return nil, err
	}
	t, err := exportTree(dir)
	if err != nil {
		task.Fail(err, "")
		return nil, err
	}
	src, err := takeSource(ctx, env, d, dir, t, p.product, task)
	if err != nil {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	out.warn(src.warnings...)
	if m, err = saveSource(ctx, env, p.product, p.commit, src); err != nil {
		task.Fail(err, "")
		return nil, err
	}
	text, fields := sourceText(src)
	task.Done(text, fields...)
	return m, nil
}

// ReleasePolicy returns the priority settings of a saved release without
// scanning it: the user config's for the product, with the product's
// .secscan.toml at the release commit on top when dir is in a clone that has
// that commit, as a release scan reads them.
func ReleasePolicy(ctx context.Context, cfg *config.Config, dir, product, commit string) (findings.Policy, error) {
	policy := cfg.Resolve(&config.ProductFile{Product: product}, "").Policy
	top, err := gitrepo.Top(ctx, dir)
	if err != nil {
		return policy, nil // not in a clone: the user config alone
	}
	data, ok, err := gitrepo.Show(ctx, top, commit, config.RepoFile)
	if err != nil || !ok {
		return policy, err
	}
	pf, err := config.ParseProductFile(data, config.RepoFile+" at "+commit[:min(7, len(commit))])
	if err != nil {
		return policy, err
	}
	if p := cfg.Resolve(pf, gitrepo.Origin(ctx, top)); p.Name == product {
		return p.Policy, nil
	}
	return policy, nil // a clone of another product
}
