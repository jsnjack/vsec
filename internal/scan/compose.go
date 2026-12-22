package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/gitrepo"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"
)

// RunAll scans several targets and reports their findings together. Each
// target is saved or not as when it is scanned alone.
func RunAll(ctx context.Context, env *Env, d *Data, targets []target.Target) (*Outcome, error) {
	if len(targets) == 1 {
		return Run(ctx, env, d, targets[0])
	}
	all := &Outcome{Unit: "locations", Policy: env.Config.Policy()}
	var titles []string
	saved := 0
	all.ListFiles = true
	samePolicy := true
	for i, t := range targets {
		out, err := Run(ctx, env, d, t)
		if err != nil {
			return nil, err
		}
		titles = append(titles, out.Title)
		if out.Saved {
			saved++
		}
		if i == 0 {
			all.Policy = out.Policy
		} else if !reflect.DeepEqual(out.Policy, all.Policy) {
			samePolicy = false
		}
		all.Findings = append(all.Findings, out.Findings...)
		all.Hints = append(all.Hints, out.Hints...)
		for l, k := range out.Kinds {
			if all.Kinds == nil {
				all.Kinds = map[string]string{}
			}
			all.Kinds[l] = k
		}
		all.Cross.Both += out.Cross.Both
		all.Cross.GrypeOnly += out.Cross.GrypeOnly
		all.Cross.FedoraOnly += out.Cross.FedoraOnly
		all.OwnedByRPM += out.OwnedByRPM
		all.Warnings = append(all.Warnings, out.Warnings...)
		all.Failures = append(all.Failures, out.Failures...)
		all.UnreadBases = append(all.UnreadBases, out.UnreadBases...)
		all.Changes.New += out.Changes.New
		all.Changes.Gone += out.Changes.Gone
		all.Changes.Kept += out.Changes.Kept
		all.Inventories += out.Inventories
		all.Roots = append(all.Roots, out.Roots...)
		all.ListFiles = all.ListFiles && out.ListFiles
		all.Files = append(all.Files, out.Files...)
		all.Packages = append(all.Packages, out.Packages...)
		all.ThirdParty = append(all.ThirdParty, out.ThirdParty...)
		all.Records = append(all.Records, out.Records...)
		all.SetAside = append(all.SetAside, out.SetAside...)
	}
	if !samePolicy {
		all.Policy = env.Config.Policy()
	}
	all.Title = display.Plural(len(targets), "targets")
	all.Details = []string{strings.Join(titles, ", "), fmt.Sprintf("%d of %d saved", saved, len(targets))}
	all.Saved = saved > 0
	report.Sort(all.Findings)
	sort.Strings(all.Warnings)
	all.Warnings = uniq(all.Warnings)
	sort.Strings(all.UnreadBases)
	all.UnreadBases = uniq(all.UnreadBases)
	all.Hints = uniq(all.Hints)
	return all, nil
}

// part is one target of a release named with --as, once its inventory is taken.
type part struct {
	name     string // the name its findings are reported under
	manifest *inventory.Manifest
	image    *inventory.ReleaseImage
	artifact *inventory.ReleaseArtifact
}

// SaveAs scans targets as the parts of one release, product@version, and saves
// it: a clean clone or a repository at a ref as the release's source at its
// commit, registry images by digest, the images an image pattern finds, and
// files, local images and SBOMs as artifacts by digest. The targets are the
// release; nothing else is read into it.
func SaveAs(ctx context.Context, env *Env, d *Data, targets []target.Target, product, version string) (*Outcome, error) {
	label := product + "@" + version
	task := env.Display.Task("release", "Release "+label)
	fail := func(err error) (*Outcome, error) {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	sources := 0
	for _, t := range targets {
		if t.Kind == target.Directory || t.Kind == target.Repo {
			sources++
		}
	}
	if sources > 1 {
		return fail(fmt.Errorf("--as takes one source, a clean clone or a repository at a ref; %d were given", sources))
	}
	old, err := env.Archive.Release(product, version)
	if err != nil {
		return fail(err)
	}
	settings := env.Config.Resolve(&config.ProductFile{Product: product}, "")
	out := &Outcome{Title: product + " " + version, Unit: "locations", Saved: true, Policy: settings.Policy}

	// First what to read: the repository's commit and the images a pattern
	// finds, so the plan line says it before anything large is read.
	var repo *fetchedRepo
	dir := ""
	var specs []imageSpec
	var others []target.Target
	var plan []string
	for _, t := range targets {
		switch t.Kind {
		case target.Repo:
			if repo, err = fetchRepo(ctx, env, t); err != nil {
				return fail(err)
			}
			plan = append(plan, t.Repo+" at "+repo.commit[:7])
		case target.Directory:
			dir = t.Input
			plan = append(plan, tildePath(t.Input))
		case target.Image:
			specs = append(specs, imageSpec{Name: ImageName(t.Input), Ref: t.Input})
		case target.Images:
			itask := env.Display.Task("images:"+t.Input, "Images")
			found, where, err := findImages(ctx, env, t.Input, itask.Status)
			if err != nil {
				itask.Fail(err, fixOf(err))
				return fail(err)
			}
			itask.Done(display.Plural(len(found), "images")+" found in "+where, "pattern", t.Input, "images", len(found), "found_in", where)
			specs = append(specs, found...)
		default:
			others = append(others, t)
		}
	}
	if len(specs) > 0 {
		plan = append(plan, display.Plural(len(specs), "images"))
	}
	if len(others) > 0 {
		plan = append(plan, display.Plural(len(others), "files"))
	}
	// A saved release never changes: refuse another commit before reading.
	early := ""
	if repo != nil {
		early = repo.commit
	} else if top, err := gitrepo.Top(ctx, dir); dir != "" && err == nil {
		early, _ = gitrepo.Head(ctx, top)
	}
	if dir != "" && early != "" {
		plan[0] += " at " + early[:7]
	}
	if old != nil && early != "" && old.Commit != early {
		return fail(datasync.WithFix(fmt.Errorf("release %s %s is saved already, at commit %s, not %s", product, version, old.Commit[:min(7, len(old.Commit))], early[:7]),
			"give --as another version"))
	}
	otherParts := datasync.WithFix(fmt.Errorf("release %s %s is saved already, with other parts", product, version), "give --as another version")
	if old != nil {
		task.Status("comparing with the saved release")
		same, err := samePlan(ctx, env, *old, repo != nil || dir != "", specs, len(others))
		if err != nil {
			return fail(err)
		}
		if !same {
			return fail(otherParts)
		}
	}
	env.Display.Task("plan", "Plan "+label).Done(strings.Join(plan, " · "), "reads", strings.Join(plan, " · "), "images", len(specs), "files", len(others))
	task.Progress(0, len(targets), "parts")

	// The source comes first: its .vsec.toml can change the product settings.
	var parts []part
	commit := ""
	switch {
	case dir != "":
		m, c, s, err := sourcePart(ctx, env, d, dir, product, out)
		if err != nil {
			return fail(err)
		}
		parts = append(parts, part{name: "source", manifest: m})
		commit, settings = c, s
	case repo != nil:
		s, err := repo.settings(ctx, env, product)
		if err != nil {
			return fail(err)
		}
		m, err := repo.inventory(ctx, env, d, s, out)
		if err != nil {
			return fail(err)
		}
		parts = append(parts, part{name: "source", manifest: m})
		commit, settings = repo.commit, s
	}
	out.Policy = settings.Policy

	images, err := readImages(ctx, env, specs)
	if err != nil {
		return fail(err)
	}
	for _, img := range images {
		if img.manifest == nil {
			return fail(fmt.Errorf("image %s (%s): %s", img.rec.Name, img.rec.Ref, img.rec.Missing))
		}
		rec := img.rec
		parts = append(parts, part{name: rec.Name, manifest: img.manifest, image: &rec})
	}
	artifacts := make([]part, len(others))
	err = parallel(ctx, len(others), func(i int) error {
		t := others[i]
		m, err := artifactPart(ctx, env, t)
		if err != nil {
			return err
		}
		artifacts[i] = part{name: m.Location, manifest: m, artifact: &inventory.ReleaseArtifact{Name: m.Location, Input: targetInput(t), Inventory: m.ID}}
		return nil
	})
	if err != nil {
		return fail(err)
	}
	parts = append(parts, artifacts...)

	rec := inventory.ReleaseRecord{Product: product, Release: version, Commit: commit, Scanned: time.Now().UTC(), Composed: true}
	row := store.Release{Product: product, Release: version, Commit: commit, Scanned: rec.Scanned, Inventories: map[string]string{}, Policy: &settings.Policy}
	manifests, nImages, nArtifacts := addParts(parts, &rec, row.Inventories)
	if old != nil && (old.Commit != commit || !sameParts(*old, rec)) {
		return fail(otherParts)
	}
	if commit != "" {
		out.Details = append(out.Details, "commit "+commit[:7])
	}
	if nImages > 0 {
		out.Details = append(out.Details, display.Plural(nImages, "images"))
	}
	if nArtifacts > 0 {
		out.Details = append(out.Details, display.Plural(nArtifacts, "artifacts"))
	}
	task.Done(strings.Join(append(append([]string{}, out.Details...), display.Plural(len(parts), "parts")), " · "),
		"product", product, "release", version, "commit", commit, "images", nImages, "artifacts", nArtifacts)

	if err := matchSaved(ctx, env, d, manifests, out); err != nil {
		return nil, err
	}
	if err := env.Archive.SaveRelease(rec); err != nil {
		return nil, err
	}
	if err := env.Store.SaveRelease(ctx, row); err != nil {
		return nil, err
	}
	out.Details = append(out.Details, "release saved")
	report.Sort(out.Findings)
	sort.Strings(out.Warnings)
	out.Warnings = uniq(out.Warnings)
	return out, nil
}

// addParts adds the parts of a release to its record and to inventories, the
// index row's name → inventory id, each under a name of its own: "web (2)"
// for a second part named web. Each manifest takes its part's name as its
// location, so the findings of two images with the same short name stay
// apart. It returns the inventories to match, each once, and how many images
// and artifacts the release holds.
func addParts(parts []part, rec *inventory.ReleaseRecord, inventories map[string]string) (manifests []*inventory.Manifest, images, artifacts int) {
	seen := map[string]bool{}
	for _, p := range parts {
		name := p.name
		for n := 2; inventories[name] != ""; n++ {
			name = fmt.Sprintf("%s (%d)", p.name, n)
		}
		inventories[name] = p.manifest.ID
		p.manifest.Location = name
		switch {
		case p.image != nil:
			p.image.Name = name
			rec.Images = append(rec.Images, *p.image)
			images++
		case p.artifact != nil:
			p.artifact.Name = name
			rec.Artifacts = append(rec.Artifacts, *p.artifact)
			artifacts++
		default:
			rec.Source = p.manifest.ID
		}
		if !seen[p.manifest.ID] {
			seen[p.manifest.ID] = true
			manifests = append(manifests, p.manifest)
		}
	}
	return manifests, images, artifacts
}

// sameParts reports whether two records of a release hold the same inventories.
func sameParts(a, b inventory.ReleaseRecord) bool {
	ids := func(r inventory.ReleaseRecord) []string {
		out := []string{r.Source}
		for _, img := range r.Images {
			out = append(out, inventory.ImageID(img.Digest))
		}
		for _, art := range r.Artifacts {
			out = append(out, art.Inventory)
		}
		sort.Strings(out)
		return out
	}
	return reflect.DeepEqual(ids(a), ids(b))
}

// samePlan reports whether what a command names can be a saved release, before
// anything is read: a source or none, as many artifacts, and the same images
// by digest. A digest costs one manifest request, or none when the reference
// names one the archive holds. The parts are compared in full once read.
func samePlan(ctx context.Context, env *Env, old inventory.ReleaseRecord, source bool, specs []imageSpec, artifacts int) (bool, error) {
	if source != (old.Commit != "") || artifacts != len(old.Artifacts) || len(specs) != len(old.Images) {
		return false, nil
	}
	digests := make([]string, len(specs))
	err := parallel(ctx, len(specs), func(i int) error {
		d, err := imageDigest(ctx, env, specs[i].Ref)
		if err != nil {
			return fmt.Errorf("image %s (%s): %w", specs[i].Name, specs[i].Ref, err)
		}
		digests[i] = d
		return nil
	})
	if err != nil {
		return false, err
	}
	saved := make([]string, 0, len(old.Images))
	for _, img := range old.Images {
		saved = append(saved, img.Digest)
	}
	slices.Sort(digests)
	slices.Sort(saved)
	return slices.Equal(digests, saved), nil
}

// sourcePart takes the source inventory of a release named with --as: the top
// of a clean clone, saved at its commit under product. It returns the product
// settings, with the clone's .vsec.toml on top of the user config.
func sourcePart(ctx context.Context, env *Env, d *Data, dir, product string, out *Outcome) (*inventory.Manifest, string, config.Product, error) {
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	t, err := listTree(ctx, dir)
	if err != nil {
		return nil, "", config.Product{}, err
	}
	notSaved := func(why, fix string) (*inventory.Manifest, string, config.Product, error) {
		return nil, "", config.Product{}, datasync.WithFix(fmt.Errorf("%s %s; --as saves a release's source only at a commit", tildePath(dir), why), fix)
	}
	if t.top == "" {
		return notSaved("is not in a git repository", "scan it without --as")
	}
	if dir != t.top {
		return notSaved("is a subdirectory", "give the top of the repository, "+tildePath(t.top))
	}
	changes, err := gitrepo.Changes(ctx, t.top)
	if err != nil {
		return nil, "", config.Product{}, err
	}
	if changes > 0 {
		return notSaved("has "+display.Plural(changes, "changed files"), "commit them, or scan without --as")
	}
	hidden, err := gitrepo.Hidden(ctx, t.top)
	if err != nil {
		return nil, "", config.Product{}, err
	}
	if hidden > 0 {
		return notSaved("has "+hiddenText(hidden)+" (assume-unchanged, skip-worktree or outside a sparse checkout)",
			"list them with git ls-files -v | grep -v ^H, or scan without --as")
	}
	commit, err := gitrepo.Head(ctx, t.top)
	if err != nil {
		return notSaved("has no commits", "commit first")
	}
	pf, err := readProductFile(filepath.Join(t.top, config.RepoFile))
	if err != nil {
		return nil, "", config.Product{}, err
	}
	if pf == nil {
		pf = &config.ProductFile{}
	}
	if pf.Product != "" && pf.Product != product {
		return nil, "", config.Product{}, fmt.Errorf("%s names product %s in %s, not %s", tildePath(dir), pf.Product, config.RepoFile, product)
	}
	pf.Product = product
	settings := env.Config.Resolve(pf, gitrepo.Origin(ctx, t.top))
	task := env.Display.Task("source", filepath.Base(dir))
	m, err := env.Archive.Source(product, commit)
	if err != nil {
		task.Fail(err, "")
		return nil, "", settings, err
	}
	if m != nil {
		task.Done(archivedText(m)+" · commit "+commit[:7], append([]any{"commit", commit}, sbomFields(m, report.SBOMArchive)...)...)
		return m, commit, settings, nil
	}
	src, err := takeSource(ctx, env, d, dir, t, settings, task)
	if err != nil {
		task.Fail(err, fixOf(err))
		return nil, "", settings, err
	}
	out.warn(src.warnings...)
	if m, err = saveSource(ctx, env, settings, commit, src); err != nil {
		task.Fail(err, "")
		return nil, "", settings, err
	}
	text, fields := sourceText(src)
	task.Done("SBOM taken now and saved · "+text, append(fields, sbomFields(m, report.SBOMNew)...)...)
	return m, commit, settings, nil
}

// targetInput returns a target as the user would give it again: a path, or
// a local image with its prefix.
func targetInput(t target.Target) string { return t.Input }

// artifactPart takes and saves the inventory of a file, a local image or an
// SBOM, stored by the digest of what was read, so the same artifact given
// again is read once.
func artifactPart(ctx context.Context, env *Env, t target.Target) (*inventory.Manifest, error) {
	label := artifactName(t)
	task := env.Display.Task("artifact:"+t.Input, label)
	fail := func(err error) (*inventory.Manifest, error) {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	task.Status("hashing")
	digest, err := artifactDigest(ctx, t)
	if err != nil {
		return fail(err)
	}
	m, err := env.Archive.Artifact(digest)
	if err != nil {
		return fail(err)
	}
	if m != nil {
		task.Done(archivedText(m)+" · "+shortDigest(digest), append([]any{"digest", digest}, sbomFields(m, report.SBOMArchive)...)...)
		return m, nil
	}
	man := inventory.Manifest{Digest: digest, Refs: []string{targetInput(t)}, Location: label, Tools: toolVersions(env.Version)}
	var files map[string][]byte
	var s *engine.SBOM
	if t.Kind == target.SBOM {
		f, err := os.Open(t.Input)
		if err != nil {
			return fail(fmt.Errorf("open %s: %w", t.Input, err))
		}
		s, err = engine.ReadSBOM(f)
		if cerr := f.Close(); cerr != nil {
			traceErr("close SBOM", cerr)
		}
		if err != nil {
			return fail(err)
		}
		if err := s.UnreadFiles(); err != nil {
			return fail(fmt.Errorf("the SBOM %s lacks files Syft could not read: %w", t.Input, err))
		}
		var buf strings.Builder
		if err := s.Write(&writerAdapter{&buf}); err != nil {
			return fail(err)
		}
		files = map[string][]byte{inventory.SBOMFile: []byte(buf.String())}
	} else {
		binDir, err := os.MkdirTemp("", "vsec-bin-")
		if err != nil {
			return fail(fmt.Errorf("create binary directory: %w", err))
		}
		defer func() {
			if err := os.RemoveAll(binDir); err != nil {
				traceErr("remove Go binaries", err)
			}
		}()
		input := t.Input
		if t.Kind == target.File {
			input = "file:" + t.Input // Syft's prefix: read the path as a file, never guess
		}
		if input, err = saveLocalImage(ctx, input, binDir, task); err != nil {
			return fail(err)
		}
		var bins []engine.GoBinary
		if s, bins, err = engine.CatalogInput(ctx, input, binDir, env.Version, task.Status); err != nil {
			return fail(err)
		}
		if files, err = imageFiles(ctx, s, bins, &man, task); err != nil {
			return fail(err)
		}
	}
	man.Distro = s.Distro()
	if m, err = env.Archive.SaveArtifact(ctx, man, files); err != nil {
		return fail(err)
	}
	if err := env.Store.SaveInventory(ctx, indexRow(m, env.Archive)); err != nil {
		return fail(err)
	}
	task.Done("SBOM taken now and saved · "+display.Plural(len(s.Packages()), "packages")+" · "+shortDigest(digest),
		append([]any{"digest", digest, "packages", len(s.Packages())}, sbomFields(m, report.SBOMNew)...)...)
	return m, nil
}

// artifactName is the name an artifact's findings are reported under: the
// image name of a podman: or docker: image, or else the file's base name.
func artifactName(t target.Target) string {
	if t.Kind == target.Local {
		scheme, rest, _ := strings.Cut(t.Input, ":")
		if scheme == "podman" || scheme == "docker" || scheme == "containerd" {
			return ImageName(rest)
		}
		return filepath.Base(rest)
	}
	return filepath.Base(t.Input)
}

// artifactDigest identifies an artifact: the image id of a podman: or docker:
// image, which saving it again does not change, or the SHA-256 of a file.
func artifactDigest(ctx context.Context, t target.Target) (string, error) {
	path := t.Input
	if t.Kind == target.Local {
		scheme, rest, _ := strings.Cut(t.Input, ":")
		switch scheme {
		case "podman", "docker":
			out, err := exec.CommandContext(ctx, scheme, "image", "inspect", "--format", "{{.Id}}", rest).Output()
			if err != nil {
				return "", fmt.Errorf("%s image inspect %s: %w", scheme, rest, err)
			}
			id := strings.TrimPrefix(strings.TrimSpace(string(out)), "sha256:")
			if id == "" {
				return "", fmt.Errorf("%s image inspect %s: no image id", scheme, rest)
			}
			return "sha256:" + id, nil
		case "docker-archive", "oci-archive", "singularity":
			path = rest
		default:
			return "", datasync.WithFix(fmt.Errorf("%s cannot be saved with --as", t.Input),
				"save the image to an archive (oci-archive:) or push it and give its registry reference")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			traceErr("close artifact", err)
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
