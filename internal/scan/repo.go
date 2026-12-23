package scan

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/discover"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/gitrepo"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/target"
)

// fetchedRepo is a repository at a ref in vsec's cache clone.
type fetchedRepo struct {
	target target.Target
	dir    string // the cache clone
	url    string // what it was fetched from
	commit string
	kind   string          // gitrepo.RefTag, RefBranch or RefCommit
	base   string          // the address its relative submodule addresses start from
	files  *exportedCommit // the commit's files while a scan needs them, or nil
}

// exportedCommit is a commit exported into a directory of this scan's own.
type exportedCommit struct {
	dir  string
	tree tree
	left []string // its submodules that addSubmodules left out
}

// what says what was fetched: "tag v1.4.2 at 86001d6".
func (r *fetchedRepo) what() string {
	if r.kind == gitrepo.RefCommit {
		return "commit " + r.commit[:7]
	}
	return r.kind + " " + r.target.Ref + " at " + r.commit[:7]
}

var pruneOnce sync.Once

// fetchRepo fetches a REPO@REF target into vsec's cache clone of the
// repository. Clones no scan used for gitrepo.CloneMaxAge are deleted first,
// once per process.
func fetchRepo(ctx context.Context, env *Env, t target.Target) (*fetchedRepo, error) {
	if env.CacheDir == "" {
		return nil, errors.New("no cache directory for repositories")
	}
	pruneOnce.Do(func() {
		for _, dir := range gitrepo.PruneClones(env.CacheDir, gitrepo.CloneMaxAge) {
			traceErr("pruned unused cache clone", errors.New(dir))
		}
	})
	r := &fetchedRepo{
		target: t,
		dir:    gitrepo.CloneDir(env.CacheDir, config.NormalizeRemote(t.Repo)),
		url:    config.FetchURL(t.Repo),
	}
	r.base = r.url
	if t.From != "" {
		// As the clone has it: r.url is SSH, and in lower case.
		r.url, r.base = t.From, withoutLogin(gitrepo.Origin(ctx, t.From))
	}
	task := env.Display.Task("repo:"+t.Input, "Repository")
	task.Status("fetching " + t.Ref + " from " + r.url)
	commit, kind, err := gitrepo.FetchRef(ctx, r.dir, r.url, t.Ref)
	if err != nil {
		switch {
		case errors.Is(err, gitrepo.ErrShortCommit):
			err = datasync.WithFix(err, "give the full 40-character commit")
		case errors.Is(err, gitrepo.ErrInvalidRef):
			err = datasync.WithFix(err, "give one tag, branch or full commit")
		case errors.Is(err, gitrepo.ErrOptionAddress):
			err = datasync.WithFix(err, "give the repository as host/path, an SSH address or a URL")
		case fixOf(err) == "":
			err = datasync.WithFix(err, "check that git can read it: git ls-remote "+r.url)
		}
		task.Fail(err, fixOf(err))
		return nil, err
	}
	r.commit, r.kind = commit, kind
	task.Done(r.what()+" · "+r.url, "repo", t.Repo, "kind", kind, "ref", t.Ref, "commit", commit, "url", r.url)
	return r, nil
}

// read runs fn with the clone's lock taken shared, so that no fetch changes
// the clone while fn reads it. Only the reads hold the lock: a fetch of the
// same repository by another process waits for them, not for the whole scan.
func (r *fetchedRepo) read(fn func() error) error { return readClone(r.dir, fn) }

func readClone(dir string, fn func() error) error {
	release, err := gitrepo.ReadLock(dir)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

// settings reads the product settings at the fetched commit: its .vsec.toml
// on top of the user config section whose remote is this repository. product
// is the name --as gives, or "" to take the name from .vsec.toml, the user
// config, or else the repository's last part.
func (r *fetchedRepo) settings(ctx context.Context, env *Env, product string) (config.Product, error) {
	pf := &config.ProductFile{}
	var data []byte
	var ok bool
	err := r.read(func() (err error) {
		data, ok, err = gitrepo.Show(ctx, r.dir, r.commit, config.RepoFile)
		return err
	})
	if err != nil {
		return config.Product{}, err
	}
	if ok {
		if pf, err = config.ParseProductFile(data, config.RepoFile+" at "+r.target.Ref); err != nil {
			return config.Product{}, err
		}
	}
	if product != "" {
		if pf.Product != "" && pf.Product != product {
			return config.Product{}, fmt.Errorf("%s at %s names product %s, not %s", config.RepoFile, r.target.Ref, pf.Product, product)
		}
		pf.Product = product
	}
	p := env.Config.Resolve(pf, r.target.Repo)
	if p.Name == "" {
		p.Name = repoName(r.target.Repo)
	}
	return p, nil
}

// repoName is the last part of a repository address: shop for
// github.com/acme/shop.
func repoName(address string) string {
	return path.Base(config.NormalizeRemote(address))
}

// MergeBase is side A of vsec diff --base REF: the commit where the branch
// of the clone that holds dir left REF, as a target of the clone's origin at
// that commit. It is scanned and saved as that commit of the repository, as
// REPO@COMMIT is, but fetched from the clone, which holds it: a commit is the
// same wherever it is read, and the clone needs no network or login, which a
// CI checkout may keep in its own config.
func MergeBase(ctx context.Context, dir, ref string) (target.Target, error) {
	top, err := gitrepo.Top(ctx, dir)
	if err != nil {
		return target.Target{}, datasync.WithFix(fmt.Errorf("--base %s: %s: %w", ref, tildePath(dir), err), "run it in a clone of the repository, or name A: vsec diff REPO@REF B")
	}
	commit, err := gitrepo.MergeBase(ctx, top, ref)
	if err != nil {
		return target.Target{}, fmt.Errorf("--base %s: %w", ref, err)
	}
	origin := gitrepo.Origin(ctx, top)
	if origin == "" {
		return target.Target{}, datasync.WithFix(fmt.Errorf("--base %s: the clone at %s has no origin remote to name the repository by", ref, tildePath(top)),
			"name A: vsec diff REPO@"+commit+" "+tildePath(dir))
	}
	repo := fetchAddress(origin)
	return target.Target{Kind: target.Repo, Input: repo + "@" + commit, Repo: repo, Ref: commit, From: top}, nil
}

// fetchAddress is how a REPO@REF target names the clone's origin: host/path,
// or the origin as written when it names a port, which host/path would drop
// so that the fetch went to the default port. It has no login.
func fetchAddress(origin string) string {
	if u, err := url.Parse(origin); err == nil && u.Port() != "" {
		return withoutLogin(origin)
	}
	return config.NormalizeRemote(origin)
}

// withoutLogin drops the credentials of an address, which would be printed and
// saved with it: an HTTPS login goes through git's credential helper, and SSH
// keeps only its user.
func withoutLogin(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.User == nil {
		return address
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		u.User = nil
	} else {
		u.User = url.User(u.User.Username())
	}
	return u.String()
}

// export writes the commit's files with git archive into a directory of this
// scan's own, which removeExport deletes. Its submodules are empty directories
// until addSubmodules fills those a Go module needs.
func (r *fetchedRepo) export(ctx context.Context) (err error) {
	dir, err := os.MkdirTemp("", "vsec-src-")
	if err != nil {
		return fmt.Errorf("create source directory: %w", err)
	}
	r.files = &exportedCommit{dir: dir}
	defer func() {
		if err != nil {
			r.removeExport()
		}
	}()
	if err = r.read(func() error { return gitrepo.Archive(ctx, r.dir, r.commit, dir, ".") }); err != nil {
		return err
	}
	r.files.tree, err = exportTree(dir)
	return err
}

func (r *fetchedRepo) removeExport() {
	if err := os.RemoveAll(r.files.dir); err != nil {
		traceErr("remove source tree", err)
	}
	r.files = nil
}

// inventory returns the source inventory of the fetched commit under the
// product, taken from its exported files, exported here when the caller has
// not, unless the archive holds it already.
func (r *fetchedRepo) inventory(ctx context.Context, env *Env, d *Data, product config.Product, out *Outcome) (*inventory.Manifest, error) {
	task := env.Display.Task("source", "Source")
	m, err := env.Archive.Source(product.Name, r.commit)
	if err != nil {
		task.Fail(err, "")
		return nil, err
	}
	if m != nil {
		task.Done(archivedText(m)+" · commit "+r.commit[:7], append([]any{"commit", r.commit}, sbomFields(m, report.SBOMArchive)...)...)
		return m, nil
	}
	if r.files == nil {
		task.Status("git archive")
		if err := r.export(ctx); err != nil {
			task.Fail(err, "")
			return nil, err
		}
		defer r.removeExport()
	}
	if err := r.addSubmodules(ctx, env, task); err != nil {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	src, err := takeSource(ctx, env, d, r.files.dir, r.files.tree, product, task)
	if err != nil {
		if len(r.files.left) > 0 && fixOf(err) == "" && ctx.Err() == nil {
			err = datasync.WithFix(err, "if the Go module needs a file of a git submodule vsec left out ("+strings.Join(r.files.left, ", ")+
				"), scan a clone that has it checked out")
		}
		task.Fail(err, fixOf(err))
		return nil, err
	}
	out.warn(src.warnings...)
	if m, err = saveSource(ctx, env, product, r.commit, src); err != nil {
		task.Fail(err, "")
		return nil, err
	}
	text, fields := sourceText(src)
	task.Done("SBOM taken now and saved · "+text, append(fields, sbomFields(m, report.SBOMNew)...)...)
	return m, nil
}

// scanRepo scans a repository at a ref: the lockfiles, requirements and Go
// modules of that commit, fetched into vsec's cache. It is saved as the
// product's commit, not as a release: only --as makes a release. As a side of
// c compared with a directory, the base images its files pull are read and
// reported as the directory's are.
func scanRepo(ctx context.Context, env *Env, d *Data, t target.Target, c *Comparison) (*Outcome, error) {
	r, err := fetchRepo(ctx, env, t)
	if err != nil {
		return nil, err
	}
	product, err := r.settings(ctx, env, "")
	if err != nil {
		return nil, err
	}
	out := &Outcome{Title: product.Name + " " + t.Ref, Unit: "locations", Saved: true, Policy: product.Policy, ListFiles: true}
	var images *baseReading
	if c.readsRepoBases() {
		// Exported also when the source's inventory is in the archive, which
		// does not hold the Containerfiles.
		if err := r.export(ctx); err != nil {
			return nil, err
		}
		defer r.removeExport()
		images = startBaseImages(ctx, env, discover.Find(r.files.dir, r.files.tree.files), out, c)
	}
	m, err := r.inventory(ctx, env, d, product, out)
	manifests := []*inventory.Manifest{m}
	if images != nil {
		manifests = append(manifests, images.wait()...)
	}
	if err != nil {
		return nil, err
	}
	if images != nil {
		u, err := unitFromManifest(m)
		if err != nil {
			return nil, err
		}
		images.describe(u.Packages, out)
	}
	if r.kind == gitrepo.RefCommit {
		out.Details = append(out.Details, "commit "+r.commit[:7])
	} else {
		out.Details = append(out.Details, r.kind+" "+t.Ref, "commit "+r.commit[:7])
	}
	return out, matchSaved(ctx, env, d, manifests, out)
}

// scanImages scans every image an image pattern finds, as one report; each is
// saved by digest.
func scanImages(ctx context.Context, env *Env, d *Data, t target.Target) (*Outcome, error) {
	task := env.Display.Task("images:"+t.Input, "Images")
	specs, where, err := findImages(ctx, env, t.Input, task.Status)
	if err != nil {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	task.Done(display.Plural(len(specs), "images")+" found in "+where, "pattern", t.Input, "images", len(specs), "found_in", where)
	images, err := readImages(ctx, env, specs)
	if err != nil {
		return nil, err
	}
	out := &Outcome{Title: t.Input, Unit: "images", Saved: true, Policy: env.Config.Policy()}
	out.Details = append(out.Details, display.Plural(len(specs), "images")+" found in "+where)
	var manifests []*inventory.Manifest
	for _, img := range images {
		switch {
		case img.manifest != nil:
			manifests = append(manifests, img.manifest)
		case img.rec.Missing == "not found":
			out.warn(fmt.Sprintf("image %s (%s) went missing from the registry during the scan", img.rec.Name, img.rec.Ref))
		default:
			out.Failures = append(out.Failures, fmt.Sprintf("image %s: %s", img.rec.Name, img.rec.Missing))
		}
	}
	return out, matchSaved(ctx, env, d, manifests, out)
}
