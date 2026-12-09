package scan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	ggcrname "github.com/google/go-containerregistry/pkg/name"

	"github.com/jsnjack/secscan/internal/config"
	"github.com/jsnjack/secscan/internal/datasync"
	"github.com/jsnjack/secscan/internal/display"
	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/gitrepo"
	"github.com/jsnjack/secscan/internal/inventory"
	"github.com/jsnjack/secscan/internal/registry"
	"github.com/jsnjack/secscan/internal/store"
	"github.com/jsnjack/secscan/internal/target"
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

// Lookup answers target.Detect's questions: the tags of the repository around
// the current directory, and the products secscan has settings for.
func Lookup(env *Env) target.Lookup {
	return target.Lookup{
		IsTag: IsTag(env.Cwd),
		IsProduct: func(ctx context.Context, name string) bool {
			if _, ok := env.Config.Products[name]; ok {
				return true
			}
			product, _ := cloneProduct(ctx, env)
			return product == name
		},
	}
}

// cloneProduct returns the product of the clone around the current directory,
// named by its .secscan.toml or by the user config's remote, and the clone's
// top; "" outside a clone of a known product.
func cloneProduct(ctx context.Context, env *Env) (product, top string) {
	top, err := gitrepo.Top(ctx, env.Cwd)
	if err != nil {
		return "", ""
	}
	pf, err := readProductFile(filepath.Join(top, config.RepoFile))
	if err != nil {
		return "", ""
	}
	return env.Config.Resolve(pf, gitrepo.Origin(ctx, top)).Name, top
}

// releasePlan is what a release resolves to before anything is fetched.
type releasePlan struct {
	repo    string // the git directory the release is read from: a clone, or secscan's mirror
	tag     string // the release as named: a tag, or a commit
	commit  string
	product config.Product
	images  []imageSpec
	old     *inventory.ReleaseRecord
}

// imageSpec is one image a release ships: the name findings are reported
// under, and its reference.
type imageSpec struct {
	Name string
	Ref  string
}

// releaseRepo returns the git directory to read a release from and its origin.
// A release named product@version is read from secscan's mirror of the
// product's remote, or from the clone around the current directory when the
// product has no remote but the clone is of it. A bare tag is read from that
// clone.
func releaseRepo(ctx context.Context, env *Env, product string) (repo, origin string, mirror bool, err error) {
	if product != "" {
		if up, ok := env.Config.Products[product]; ok && up.Remote != "" {
			if env.CacheDir == "" {
				return "", "", false, errors.New("no cache directory for release mirrors")
			}
			return MirrorDir(env.CacheDir, product), up.Remote, true, nil
		}
		if name, top := cloneProduct(ctx, env); name == product {
			return top, gitrepo.Origin(ctx, top), false, nil
		}
		return "", "", false, datasync.WithFix(fmt.Errorf("product %s has no remote to fetch its releases from", product),
			fmt.Sprintf("set remote in [products.%s] of %s, or run the scan in a clone of %s", product, userConfigName(env), product))
	}
	top, err := gitrepo.Top(ctx, env.Cwd)
	if errors.Is(err, gitrepo.ErrNotRepository) {
		return "", "", false, datasync.WithFix(err, "name the release as product@version, or run the scan in a clone of the product")
	}
	if err != nil {
		return "", "", false, err
	}
	return top, gitrepo.Origin(ctx, top), false, nil
}

// MirrorDir is the bare repository release scans fetch a product's releases
// into.
func MirrorDir(cacheDir, product string) string {
	return filepath.Join(cacheDir, "git", strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(product)+".git")
}

// planRelease resolves a release to its commit, the product settings at that
// commit and the images the release ships. product is "" for a tag of the
// clone around the current directory.
func planRelease(ctx context.Context, env *Env, product, version string, status func(string)) (*releasePlan, error) {
	repo, origin, mirror, err := releaseRepo(ctx, env, product)
	if err != nil {
		return nil, err
	}
	var commit string
	if mirror {
		status("fetching " + version)
		url := config.FetchURL(origin)
		if commit, err = gitrepo.FetchRelease(ctx, repo, url, version); err != nil {
			if errors.Is(err, gitrepo.ErrShortCommit) {
				return nil, datasync.WithFix(err, "give the full commit hash, or a tag")
			}
			return nil, datasync.WithFix(err, fmt.Sprintf("check remote in [products.%s] of %s; for a private repository use an SSH address such as git@github.com:org/repo.git", product, userConfigName(env)))
		}
		if commit == "" {
			return nil, fmt.Errorf("%s has no tag %s", url, version)
		}
	} else {
		if commit, err = gitrepo.Commit(ctx, repo, version); err != nil {
			return nil, err
		}
		if commit == "" {
			return nil, datasync.WithFix(fmt.Errorf("tag %s not found", version), "run git fetch --tags")
		}
	}
	p := &releasePlan{repo: repo, tag: version, commit: commit}
	data, ok, err := gitrepo.Show(ctx, repo, commit, config.RepoFile)
	if err != nil {
		return nil, err
	}
	pf := &config.ProductFile{}
	if ok {
		if pf, err = config.ParseProductFile(data, config.RepoFile+" at "+version); err != nil {
			return nil, err
		}
	}
	if product != "" {
		if pf.Product != "" && pf.Product != product {
			return nil, fmt.Errorf("%s at %s names product %s, not %s", config.RepoFile, version, pf.Product, product)
		}
		pf.Product = product
	}
	p.product = env.Config.Resolve(pf, origin)
	if p.product.Name == "" {
		return nil, datasync.WithFix(fmt.Errorf("no product settings for this repository at %s", version),
			"add product = \"<name>\" to .secscan.toml, or a [products.<name>] section with this remote to "+userConfigName(env))
	}
	if p.old, err = env.Archive.Release(p.product.Name, version); err != nil {
		return nil, err
	}
	if p.old != nil && p.old.Commit != commit {
		return nil, fmt.Errorf("release %s %s was saved at commit %s, the tag now points to %s", p.product.Name, version, p.old.Commit[:min(7, len(p.old.Commit))], commit[:7])
	}
	if err := p.product.CheckImages(); err != nil {
		return nil, err
	}
	var names []string
	if p.product.ImageNames != "" {
		data, ok, err := gitrepo.Show(ctx, repo, commit, p.product.ImageNames)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("image_names file %s not found at %s", p.product.ImageNames, version)
		}
		names = imageNames(data)
	}
	if p.images, err = expandImages(p.product.Images, names, config.Vars{Tag: version, Commit: commit}); err != nil {
		return nil, fmt.Errorf("product %s: %w", p.product.Name, err)
	}
	return p, nil
}

// expandImages fills a release's image templates: one with {name} once for
// each name, any other once. An image is reported under its {name}, or else
// under the last part of its repository; images that would share a name are
// reported under their whole repository instead.
func expandImages(templates, names []string, v config.Vars) ([]imageSpec, error) {
	var out []imageSpec
	seen := map[string]bool{}
	add := func(name, ref string) error {
		if _, err := ggcrname.ParseReference(ref); err != nil {
			return fmt.Errorf("image %s: %w", ref, err)
		}
		if !seen[ref] {
			seen[ref] = true
			out = append(out, imageSpec{Name: name, Ref: ref})
		}
		return nil
	}
	for _, t := range templates {
		if !strings.Contains(t, "{name}") {
			ref := config.Fill(t, "", v)
			if err := add(ImageName(ref), ref); err != nil {
				return nil, err
			}
			continue
		}
		for _, n := range names {
			if err := add(n, config.Fill(t, n, v)); err != nil {
				return nil, err
			}
		}
	}
	count := map[string]int{}
	for _, s := range out {
		count[s.Name]++
	}
	taken := map[string]bool{}
	for i := range out {
		if count[out[i].Name] > 1 {
			out[i].Name = imageRepository(out[i].Ref)
		}
		if taken[out[i].Name] {
			return nil, fmt.Errorf("two images are both reported as %s; give them different repositories", out[i].Name)
		}
		taken[out[i].Name] = true
	}
	return out, nil
}

// imageRepository returns an image reference without its tag or digest.
func imageRepository(ref string) string {
	if r, err := ggcrname.ParseReference(ref); err == nil {
		return r.Context().String()
	}
	return ref
}

func userConfigName(env *Env) string {
	if env.Config.Path != "" {
		return tildePath(env.Config.Path)
	}
	return "the user config"
}

// imageNames reads an image_names file: one name per line, blank lines and #
// comments skipped, duplicates dropped.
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
func scanRelease(ctx context.Context, env *Env, d *Data, t target.Target) (*Outcome, error) {
	tag := t.Input
	label := tag
	if t.Product != "" {
		label = t.Product + "@" + tag
	}
	task := env.Display.Task("release", "Release "+label)
	p, err := planRelease(ctx, env, t.Product, tag, task.Status)
	if err != nil {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	out := &Outcome{
		Title:   p.product.Name + " " + tag,
		Details: []string{"commit " + p.commit[:7], display.Plural(len(p.images), "images")},
		Unit:    "locations",
		Saved:   true,
		Policy:  p.product.Policy,
	}
	task.Progress(0, len(p.images), "images")

	var srcManifest *inventory.Manifest
	var srcErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srcManifest, srcErr = releaseSource(ctx, env, d, p, out)
	}()

	images := make([]releaseImage, len(p.images))
	var mu sync.Mutex
	finished := 0
	err = parallel(ctx, len(p.images), func(i int) error {
		images[i] = readReleaseImage(ctx, env, p, p.images[i])
		mu.Lock()
		finished++
		task.Progress(finished, len(p.images), "images")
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
	text := fmt.Sprintf("commit %s · %s · %d already stored", p.commit[:7], display.Plural(len(p.images), "images"), stored)
	fields := []any{"product", p.product.Name, "commit", p.commit, "images", len(p.images), "stored", stored}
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
func readReleaseImage(ctx context.Context, env *Env, p *releasePlan, spec imageSpec) releaseImage {
	name, ref := spec.Name, spec.Ref
	task := env.Display.Task("image:"+name, name)
	out := releaseImage{rec: inventory.ReleaseImage{Name: name, Ref: ref}}
	if p.old != nil {
		for _, img := range p.old.Images {
			if img.Name != name || img.Ref != ref || img.Digest == "" {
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
	if err := gitrepo.Archive(ctx, p.repo, p.commit, dir); err != nil {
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
// .secscan.toml at the release commit on top, as a release scan reads them.
// The file is read from secscan's mirror of the product when it holds the
// commit, or else from the clone around dir.
func ReleasePolicy(ctx context.Context, cfg *config.Config, cacheDir, dir, product, commit string) (findings.Policy, error) {
	policy := cfg.Resolve(&config.ProductFile{Product: product}, "").Policy
	repo, origin := "", ""
	if up, ok := cfg.Products[product]; ok && up.Remote != "" && cacheDir != "" {
		mirror := MirrorDir(cacheDir, product)
		if c, err := gitrepo.Commit(ctx, mirror, commit); err == nil && c != "" {
			repo, origin = mirror, up.Remote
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
	if p := cfg.Resolve(pf, origin); p.Name == product {
		return p.Policy, nil
	}
	return policy, nil // a clone of another product
}
