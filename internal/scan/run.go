package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/diagnostics"
	"github.com/jsnjack/vsec/internal/discover"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/gitrepo"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"
)

// Outcome is the result of one scan.
type Outcome struct {
	Title       string
	Details     []string
	Unit        string // what locations are, for the result line; "" leaves it out
	Findings    []findings.Finding
	Cross       findings.CrossCheck
	OwnedByRPM  int
	Warnings    []string
	Failures    []string // parts that could not be read; the command exits 1
	UnreadBases []string // base images the registry did not give, each also in Warnings: Findings lack theirs
	// UnresolvedBases are the base images named by a variable without a
	// default, once per file that uses it.
	UnresolvedBases []string
	Saved           bool
	Changes         store.Change
	Inventories     int
	Roots           []report.Root          // the places the scan read
	Files           []report.File          // the files it found packages in
	Packages        []report.Installed     // every package it read, for the HTML report
	ThirdParty      []report.ThirdPartyRPM // the RPMs the distributions did not build, which only what vsec found inside is checked for
	ListFiles       bool                   // list every file in the terminal: a scan of directories and repositories
	Policy          findings.Policy        // the product's priority settings, for the HTML report
	Kinds           map[string]string      // location → inventory kind (image, source or artifact)
	Versions        report.Versions        // the versions of every package read, which diff compares
	Matched         time.Time              // when the findings were matched
	Hints           []string               // what to run next, for a person at a terminal
	// Records and SetAside are kept with Data.Evidence: the records that name
	// the packages read, and the matches rules kept out of Findings.
	Records  []findings.Record
	SetAside []findings.SetAside
	mu       sync.Mutex
}

// Header returns the report header, with the snapshot the scan used.
func (o *Outcome) Header(snap *store.Snapshot) report.Header {
	details := append([]string{}, o.Details...)
	if t := report.SBOMSummary(o.Roots); t != "" {
		details = append(details, t)
	}
	if snap != nil {
		details = append(details, MatchedText(snap, cmp.Or(o.Matched, time.Now())))
	}
	return report.Header{Title: o.Title, Details: details, Unit: o.Unit, Roots: o.Roots, Files: o.Files, Packages: o.Packages, ListFiles: o.ListFiles}
}

func (o *Outcome) add(m matched, ch store.Change) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.Findings = append(o.Findings, m.Result.Findings...)
	o.Cross.Both += m.Result.CrossCheck.Both
	o.Cross.GrypeOnly += m.Result.CrossCheck.GrypeOnly
	o.Cross.FedoraOnly += m.Result.CrossCheck.FedoraOnly
	o.OwnedByRPM += m.Result.OwnedByRPM
	o.Warnings = append(o.Warnings, m.Warnings...)
	o.Records = append(o.Records, m.Records...)
	o.SetAside = append(o.SetAside, m.SetAside...)
	o.Changes.New += ch.New
	o.Changes.Gone += ch.Gone
	o.Changes.Kept += ch.Kept
	o.Inventories++
}

func (o *Outcome) warn(w ...string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.Warnings = append(o.Warnings, w...)
}

// MatchedText says when the findings were worked out, and from which data:
// findings are never stored, so each scan matches again.
func MatchedText(snap *store.Snapshot, at time.Time) string {
	return "matched " + at.UTC().Format("2006-01-02 15:04 UTC") + " against the data of " + snap.Time.UTC().Format("2006-01-02 15:04 UTC")
}

// archivedText says that a task read its SBOM from the archive, and when
// it was saved there.
func archivedText(m *inventory.Manifest) string {
	if m.Created.IsZero() {
		return "SBOM from the archive"
	}
	return "SBOM from the archive, saved " + m.Created.UTC().Format(time.DateOnly)
}

// sbomFields are the logfmt fields that say where a saved inventory's SBOM
// came from (archive, or new when this scan took it) and where it is.
func sbomFields(m *inventory.Manifest, from string) []any {
	f := []any{"sbom", from, "inventory", m.ID, "archive", tildePath(m.Dir)}
	if !m.Created.IsZero() {
		f = append(f, "saved_at", m.Created.UTC().Format(time.RFC3339))
	}
	return f
}

// Run scans one target.
func Run(ctx context.Context, env *Env, d *Data, t target.Target) (*Outcome, error) {
	return run(ctx, env, d, t, nil)
}

// run scans one target, as a side of c unless c is nil.
func run(ctx context.Context, env *Env, d *Data, t target.Target, c *Comparison) (*Outcome, error) {
	var out *Outcome
	var err error
	switch t.Kind {
	case target.Directory:
		out, err = scanDirectory(ctx, env, d, t.Input, c)
	case target.Repo:
		out, err = scanRepo(ctx, env, d, t, c)
	case target.Images:
		out, err = scanImages(ctx, env, d, t)
	case target.Image:
		out, err = scanImage(ctx, env, d, t.Input)
	case target.File:
		out, err = scanInput(ctx, env, d, "file:"+t.Input, filepath.Base(t.Input))
	case target.Local:
		out, err = scanInput(ctx, env, d, t.Input, t.Input)
	case target.SBOM:
		out, err = scanSBOM(ctx, env, d, t.Input)
	case target.Host:
		out, err = scanHost(ctx, env, d, t.Input)
	default:
		return nil, fmt.Errorf("cannot scan a %s", t.Kind)
	}
	if err != nil {
		return nil, err
	}
	report.Sort(out.Findings)
	sort.Strings(out.Warnings)
	out.Warnings = uniq(out.Warnings)
	if env.Registry != nil {
		if _, err := env.Registry.Cache().Prune(LayerCacheAge); err != nil {
			out.warn("prune layer cache: " + err.Error())
		}
	}
	return out, nil
}

// matchSaved matches saved inventories in parallel and records their history.
func matchSaved(ctx context.Context, env *Env, d *Data, manifests []*inventory.Manifest, out *Outcome) error {
	if err := indexManifests(ctx, env, manifests); err != nil {
		return err
	}
	return matchAll(ctx, env, d, nil, manifests, out)
}

// indexManifests makes sure the store lists every saved inventory before its
// findings are recorded. A scan stopped between saving an inventory to the
// archive and listing it in the store left it unlisted, and every later scan
// that found it in the archive failed on the findings' foreign key.
func indexManifests(ctx context.Context, env *Env, manifests []*inventory.Manifest) error {
	for _, m := range manifests {
		if err := env.Store.SaveInventory(ctx, indexRow(m, env.Archive)); err != nil {
			return err
		}
	}
	return nil
}

// matchUnsaved matches one inventory that is not saved.
func matchUnsaved(ctx context.Context, env *Env, d *Data, u unit, out *Outcome) error {
	return matchAll(ctx, env, d, []unit{u}, nil, out)
}

// matchAll matches units that are not saved and saved inventories, in parallel,
// and records the history of the saved ones.
func matchAll(ctx context.Context, env *Env, d *Data, units []unit, manifests []*inventory.Manifest, out *Outcome) error {
	if out.Kinds == nil {
		out.Kinds = map[string]string{}
	}
	for _, u := range units {
		out.Kinds[u.Location] = u.Kind
	}
	for _, m := range manifests {
		out.Kinds[m.Location] = m.Kind
	}
	task := env.Display.Task("matching", "Matching")
	total := len(units) + len(manifests)
	if total > 1 {
		task.Progress(0, total, "inventories")
	}
	err := parallel(ctx, total, func(i int) error {
		var res matched
		var ch store.Change
		if i < len(units) {
			u := units[i]
			out.read(report.Root{Location: u.Location, Kind: u.Kind, Read: u.Location, SBOM: cmp.Or(u.From, report.SBOMUnsaved)}, u.Kind, u.Packages, u.ThirdParty.Packages(), u.thirdParty())
			var err error
			if res, err = d.match(ctx, u); err != nil {
				return err
			}
		} else {
			m := manifests[i-len(units)]
			u, err := unitFromManifest(m)
			if err != nil {
				return err
			}
			root := rootOf(m)
			if !env.Started.IsZero() && !m.Created.Before(env.Started) {
				root.SBOM, root.Saved = report.SBOMNew, ""
			}
			out.read(root, m.Kind, u.Packages, u.ThirdParty.Packages(), u.thirdParty())
			if res, err = d.match(ctx, u); err != nil {
				return fmt.Errorf("match %s: %w", m.ID, err)
			}
			if ch, err = env.Store.RecordFindings(ctx, m.ID, d.Snapshot, res.Result.Findings); err != nil {
				return err
			}
		}
		out.add(res, ch)
		if total > 1 {
			out.mu.Lock()
			task.Progress(out.Inventories, total, "inventories")
			out.mu.Unlock()
		}
		return nil
	})
	if err != nil {
		task.Fail(err, fixOf(err))
		return err
	}
	text, fields := matchText(out, d.Snapshot)
	task.Done(text, fields...)
	out.mu.Lock()
	out.Matched = time.Now()
	out.mu.Unlock()
	return nil
}

func matchText(out *Outcome, snap *store.Snapshot) (string, []any) {
	text := display.Plural(len(out.Findings), "findings")
	fields := []any{"findings", len(out.Findings)}
	if snap != nil {
		text = display.Plural(out.Inventories, "SBOMs") + " against the data of " + snap.Time.UTC().Format("2006-01-02 15:04 UTC") + ": " + text
		fields = append(fields, "sboms", out.Inventories, "snapshot", snap.Time.UTC().Format(time.RFC3339))
	}
	if out.Saved {
		text += fmt.Sprintf(" · %d new · %d gone", out.Changes.New, out.Changes.Gone)
		fields = append(fields, "new", out.Changes.New, "gone", out.Changes.Gone)
	}
	if c := out.Cross; c.Both+c.GrypeOnly+c.FedoraOnly > 0 {
		text += fmt.Sprintf(" · Fedora cross-check: %d agree, %d only Grype, %d only Fedora", c.Both, c.GrypeOnly, c.FedoraOnly)
		fields = append(fields, "cross_both", c.Both, "cross_grype_only", c.GrypeOnly, "cross_fedora_only", c.FedoraOnly)
	}
	return text, fields
}

// parallel runs fn for 0..n-1 on Workers goroutines and returns the errors joined.
func parallel(ctx context.Context, n int, fn func(int) error) error {
	sem := make(chan struct{}, Workers)
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				errs[i] = ctx.Err()
				return
			}
			defer func() { <-sem }()
			errs[i] = fn(i)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// scanDirectory scans a directory. The top of a git work tree with nothing to
// commit, of a known product, is saved as a commit's source inventory.
func scanDirectory(ctx context.Context, env *Env, d *Data, dir string, c *Comparison) (*Outcome, error) {
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	t, err := listTree(ctx, dir)
	if err != nil {
		return nil, err
	}
	top := t.top
	out := &Outcome{Title: tildePath(dir), Policy: env.Config.Policy(), ListFiles: true}
	product := config.Product{}
	var commit string
	if top != "" {
		pf, err := readProductFile(filepath.Join(top, config.RepoFile))
		if err != nil {
			return nil, err
		}
		origin := gitrepo.Origin(ctx, top)
		product = env.Config.Resolve(pf, origin)
		if product.Name == "" {
			product.Name = filepath.Base(top)
			if origin != "" {
				product.Name = repoName(origin)
			}
		}
		out.Policy = product.Policy
		if origin != "" {
			tag := cmp.Or(gitrepo.LatestTag(ctx, top, product.ReleaseTags), "<tag>")
			out.Hints = append(out.Hints, fmt.Sprintf("This scanned the files of the working copy. A release with its images: vsec %s@%s 'REGISTRY/PATH/*:%s' --as %s@%s",
				fetchAddress(origin), tag, tag, product.Name, tag))
		}
		changes, err := gitrepo.Changes(ctx, top)
		if err != nil {
			return nil, err
		}
		hidden, err := gitrepo.Hidden(ctx, top)
		if err != nil {
			return nil, err
		}
		if commit, err = gitrepo.Head(ctx, top); err != nil {
			commit = ""
		}
		if commit != "" {
			out.Details = append(out.Details, product.Name, gitrepo.Checkout(ctx, top))
		}
		switch {
		case commit == "":
			out.Details = append(out.Details, "no commits")
		case changes > 0:
			out.Details = append(out.Details, fmt.Sprintf("commit %s", commit[:7]), display.Plural(changes, "changed files"))
		case hidden > 0:
			out.Details = append(out.Details, fmt.Sprintf("commit %s", commit[:7]), hiddenText(hidden))
		case dir != top:
			out.Details = append(out.Details, fmt.Sprintf("commit %s", commit[:7]), "subdirectory")
		default:
			out.Saved = true
			out.Details = append(out.Details, fmt.Sprintf("commit %s", commit[:7]))
		}
	} else {
		out.Details = append(out.Details, "not a git repository")
	}
	images := startBaseImages(ctx, env, discover.Find(dir, t.files), out, c)
	units, manifests, pkgs, err := sourceUnit(ctx, env, d, dir, t, product, commit, out)
	bases := images.wait()
	if err != nil {
		return nil, err
	}
	out.Roots = []report.Root{{Location: "source", Kind: inventory.KindSource, Read: tildePath(dir), Skipped: shownPaths(dir, t.exclude)}}
	images.describe(pkgs, out)
	return out, matchAll(ctx, env, d, units, append(manifests, bases...), out)
}

// sourceUnit takes the source inventory of dir, or finds it already stored, and
// returns it as a unit to match when it is not saved or as a saved inventory,
// with its packages.
func sourceUnit(ctx context.Context, env *Env, d *Data, dir string, t tree, product config.Product, commit string, out *Outcome) ([]unit, []*inventory.Manifest, []inventory.Package, error) {
	task := env.Display.Task("source", filepath.Base(dir))
	if out.Saved {
		m, err := env.Archive.Source(product.Name, commit)
		if err != nil {
			task.Fail(err, "")
			return nil, nil, nil, err
		}
		if m != nil {
			u, err := unitFromManifest(m)
			if err != nil {
				task.Fail(err, "")
				return nil, nil, nil, err
			}
			task.Done(archivedText(m)+" · commit "+commit[:7], append([]any{"commit", commit}, sbomFields(m, report.SBOMArchive)...)...)
			return nil, []*inventory.Manifest{m}, u.Packages, nil
		}
	}
	src, err := takeSource(ctx, env, d, dir, t, product, task)
	if err != nil {
		task.Fail(err, fixOf(err))
		return nil, nil, nil, err
	}
	text, fields := sourceText(src)
	out.warn(src.warnings...)
	if !out.Saved {
		task.Done("SBOM taken now, not saved · "+text, append(fields, "sbom", report.SBOMUnsaved)...)
		return []unit{src.unit}, nil, src.unit.Packages, nil
	}
	task.Done("SBOM taken now and saved · "+text, append(fields, "sbom", report.SBOMNew)...)
	m, err := saveSource(ctx, env, product, commit, src)
	if err != nil {
		return nil, nil, nil, err
	}
	return nil, []*inventory.Manifest{m}, src.unit.Packages, nil
}

func saveSource(ctx context.Context, env *Env, product config.Product, commit string, src *sourceInventory) (*inventory.Manifest, error) {
	m, err := env.Archive.SaveSource(ctx, inventory.Manifest{
		Product: product.Name, Commit: commit, Location: "source", Tools: toolVersions(env.Version),
		NotShipped: product.NotShipped, Vendored: src.unit.Vendored, TestOnly: src.unit.TestOnly,
	}, src.files)
	if err != nil {
		return nil, err
	}
	if err := env.Store.SaveInventory(ctx, indexRow(m, env.Archive)); err != nil {
		return nil, err
	}
	return m, nil
}

// hiddenText names the files whose changes git status does not show:
// "3 files hidden from git status".
func hiddenText(n int) string {
	return display.Plural(n, "files") + " hidden from git status"
}

func readProductFile(path string) (*config.ProductFile, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return config.ParseProductFile(data, path)
}

// scanInput scans a single file, a local image or an image archive. Nothing is
// saved: it may never have been shipped.
func scanInput(ctx context.Context, env *Env, d *Data, input, label string) (*Outcome, error) {
	task := env.Display.Task("input", label)
	binDir, err := os.MkdirTemp("", "vsec-bin-")
	if err != nil {
		return nil, fmt.Errorf("create binary directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(binDir); err != nil {
			traceErr("remove Go binaries", err)
		}
	}()
	if input, err = saveLocalImage(ctx, input, binDir, task); err != nil {
		task.Fail(err, "")
		return nil, err
	}
	s, bins, err := engine.CatalogInput(ctx, input, binDir, env.Version, task.Status)
	if err != nil {
		task.Fail(err, "")
		return nil, err
	}
	u, err := unitFromSBOM(s, label)
	if err != nil {
		return nil, err
	}
	for _, b := range bins {
		u.GoFiles = append(u.GoFiles, goFile{File: b.File, Path: b.Path})
	}
	task.Done("SBOM taken now, not saved · "+display.Plural(len(u.Packages), "packages")+" · "+display.Plural(len(bins), "Go binaries"),
		"sbom", report.SBOMUnsaved, "packages", len(u.Packages), "go_binaries", len(bins))
	out := &Outcome{Title: label, Policy: env.Config.Policy(),
		Roots: []report.Root{{Location: u.Location, Kind: u.Kind, Read: input}}}
	return out, matchUnsaved(ctx, env, d, u, out)
}

// scanSBOM matches an existing SBOM.
func scanSBOM(ctx context.Context, env *Env, d *Data, path string) (*Outcome, error) {
	task := env.Display.Task("sbom", filepath.Base(path))
	f, err := os.Open(path)
	if err != nil {
		task.Fail(err, "")
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	s, err := engine.ReadSBOM(f)
	if cerr := f.Close(); cerr != nil {
		traceErr("close SBOM", cerr)
	}
	if err != nil {
		task.Fail(err, "")
		return nil, err
	}
	if err := s.UnreadFiles(); err != nil {
		err = fmt.Errorf("the SBOM %s lacks files Syft could not read: %w", path, err)
		task.Fail(err, "")
		return nil, err
	}
	u, err := unitFromSBOM(s, filepath.Base(path))
	if err != nil {
		return nil, err
	}
	u.From = report.SBOMFile
	u.Unread = "an SBOM lists an RPM's files, not what is inside them"
	u.ChangelogsUnread = "an SBOM holds no RPM changelogs"
	task.Done("SBOM read from the file, not saved · "+display.Plural(len(u.Packages), "packages"), "sbom", report.SBOMFile, "packages", len(u.Packages))
	out := &Outcome{Title: tildePath(path), Policy: env.Config.Policy(),
		Roots: []report.Root{{Location: u.Location, Kind: u.Kind, Read: tildePath(path)}}}
	return out, matchUnsaved(ctx, env, d, u, out)
}

// saveLocalImage writes a podman: or docker: image to an archive in dir with
// `podman image save` or `docker image save`, so reading it needs no daemon
// socket, and returns the archive as a Syft input. Other inputs pass through.
func saveLocalImage(ctx context.Context, input, dir string, task *display.Task) (string, error) {
	tool, ref, ok := strings.Cut(input, ":")
	if !ok || (tool != "podman" && tool != "docker") {
		return input, nil
	}
	archive := filepath.Join(dir, "image.tar")
	args := []string{"image", "save", "-o", archive, ref}
	scheme := "docker-archive:"
	if tool == "podman" {
		args = []string{"image", "save", "--format", "oci-archive", "-o", archive, ref}
		scheme = "oci-archive:"
	}
	task.Status(tool + " image save")
	cmd := exec.CommandContext(ctx, tool, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s image save %s: %w: %s", tool, ref, err, strings.TrimSpace(string(out)))
	}
	return scheme + archive, nil
}

// unitFromSBOM makes a unit of a file, an SBOM or a local image that is not
// saved: an artifact, unless the SBOM describes an image.
func unitFromSBOM(s *engine.SBOM, location string) (unit, error) {
	var buf strings.Builder
	if err := s.Write(&writerAdapter{&buf}); err != nil {
		return unit{}, err
	}
	kind := inventory.KindArtifact
	if s.IsImage() {
		kind = inventory.KindImage
	}
	return unit{Kind: kind, Location: location, SBOM: []byte(buf.String()), Packages: s.Packages(), Distro: s.Distro(), Changelogs: s.Changelogs(), ThirdParty: s.ThirdParty()}, nil
}

type writerAdapter struct{ b *strings.Builder }

func (w *writerAdapter) Write(p []byte) (int, error) { return w.b.Write(p) }

func tildePath(p string) string {
	home, err := os.UserHomeDir()
	if err == nil && (p == home || strings.HasPrefix(p, home+string(filepath.Separator))) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

func fixOf(err error) string { return datasync.FixOf(err) }

func traceErr(msg string, err error) {
	slog.Log(context.Background(), diagnostics.TraceLevel, msg, "error", err)
}
