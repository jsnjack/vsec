package scan

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/jsnjack/vsec/internal/discover"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
	"github.com/jsnjack/vsec/internal/report"
)

// baseImage is an image that Containerfiles or compose files pull.
type baseImage struct {
	Ref      string
	Files    []string // the files that use it
	Manifest *inventory.Manifest
	Packages int
	Err      error
}

// baseImages returns the images the found files pull, each once, sorted.
func baseImages(found []discover.File) []*baseImage {
	byRef := map[string]*baseImage{}
	for _, f := range found {
		for _, img := range f.Images {
			if img.Skip != "" {
				continue
			}
			b := byRef[img.Ref]
			if b == nil {
				b = &baseImage{Ref: img.Ref}
				byRef[img.Ref] = b
			}
			b.Files = append(b.Files, f.Path)
		}
	}
	out := make([]*baseImage, 0, len(byRef))
	for _, b := range byRef {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out
}

// baseReading is the reading of the base images a source tree's files pull,
// which runs while the source is catalogued.
type baseReading struct {
	found     []discover.File
	bases     []*baseImage
	manifests []*inventory.Manifest
	done      chan struct{}
}

// startBaseImages starts reading the base images the found files pull.
func startBaseImages(ctx context.Context, env *Env, found []discover.File, out *Outcome, c *Comparison) *baseReading {
	r := &baseReading{found: found, bases: baseImages(found), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.manifests = fetchBaseImages(ctx, env, r.bases, out, c)
	}()
	return r
}

// wait returns the inventories of the images that could be read.
func (r *baseReading) wait() []*inventory.Manifest {
	<-r.done
	return r.manifests
}

// describe records in out the files the scan found and pkgs, the packages of
// the source, for the report. The images must have been waited for.
func (r *baseReading) describe(pkgs []inventory.Package, out *Outcome) {
	for _, b := range r.bases {
		if b.Manifest == nil {
			continue
		}
		if u, err := unitFromManifest(b.Manifest); err == nil {
			b.Packages = len(u.Packages)
		}
	}
	for _, f := range r.found {
		for _, img := range f.Images {
			if strings.HasPrefix(img.Skip, discover.SkipUnresolved) {
				out.UnresolvedBases = append(out.UnresolvedBases, img.Ref)
			}
		}
	}
	out.Files = describeFiles(r.found, pkgs, r.bases)
	out.Packages = installedOf("source", inventory.KindSource, pkgs)
}

// fetchBaseImages reads the base images from their registries in parallel, each
// with its own display line, and saves their inventories by digest like any
// registry image. An image that cannot be read is a warning, not a failure: the
// files that name it may be built with other arguments. It is recorded in
// out.UnreadBases, so that nothing takes the findings for complete.
func fetchBaseImages(ctx context.Context, env *Env, bases []*baseImage, out *Outcome, c *Comparison) []*inventory.Manifest {
	if env.Registry == nil {
		return nil
	}
	err := parallel(ctx, len(bases), func(i int) error {
		b := bases[i]
		label := shortRef(b.Ref)
		task := env.Display.Task("base:"+b.Ref, label)
		m, stored, err := c.baseImage(ctx, env, b.Ref, task)
		if err != nil {
			b.Err = err
			if b.builtLocally() {
				task.Done("not in a registry: built locally?", "ref", b.Ref, "found", false)
				return nil
			}
			task.Warn(err.Error(), fixFor(err))
			out.warn(fmt.Sprintf("base image %s could not be read: %v", b.Ref, err))
			return nil
		}
		b.Manifest = m
		text, fields := imageText(m, stored)
		task.Done("base image · "+text, fields...)
		return nil
	})
	if err != nil {
		out.warn("read base images: " + err.Error())
	}
	var manifests []*inventory.Manifest
	for _, b := range bases {
		switch {
		case b.Manifest != nil:
			manifests = append(manifests, b.Manifest)
		case b.Err != nil && !b.builtLocally():
			out.UnreadBases = append(out.UnreadBases, b.Ref)
		}
	}
	return manifests
}

// builtLocally reports whether the image is probably one that is built from
// another Containerfile and never pushed, so that nothing is missing without it.
func (b *baseImage) builtLocally() bool {
	return localName(b.Ref) && errors.Is(b.Err, registry.ErrNotFound)
}

// localName reports whether ref names a Docker Hub image without a registry, which
// may as well be one another Containerfile builds.
func localName(ref string) bool {
	first, _, ok := strings.Cut(ref, "/")
	return !ok || (!strings.ContainsAny(first, ".:") && first != "localhost")
}

// shortRef returns the last path element of ref with its tag: fedora-minimal:44.
func shortRef(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	return path.Base(ref)
}

// testUse names what a file's packages that are not shipped are for: npm
// development dependencies, or the modules a Go module's tests need.
func testUse(ecosystem string) string {
	if ecosystem == discover.NPM {
		return "development"
	}
	return "tests"
}

// describeFiles turns what a source scan found into the report's Scanned
// section: each lockfile with its package count and the manifests it pins, each
// file whose dependencies are not checked, the base images, and one line for
// the Containerfiles and compose files.
func describeFiles(found []discover.File, pkgs []inventory.Package, bases []*baseImage) []report.File {
	counts := map[string]int{} // shipped packages per file
	testOnly := map[string]int{}
	ecosystems := map[string]string{}
	for _, p := range pkgs {
		for _, f := range p.Paths {
			rel := strings.TrimPrefix(f, "/")
			if p.Shipped {
				counts[rel]++
			} else {
				testOnly[rel]++
			}
			if ecosystems[rel] == "" {
				ecosystems[rel] = p.Ecosystem
			}
		}
	}
	pins := map[string][]string{}
	known := map[string]bool{}
	var out []report.File
	var containers, composes int
	local := map[string]bool{}
	for _, f := range found {
		known[f.Path] = true
		if f.CoveredBy != "" {
			pins[f.CoveredBy] = append(pins[f.CoveredBy], f.Path)
		}
	}
	for _, f := range found {
		switch {
		case f.Ecosystem == discover.Container:
			if discover.IsContainerfile(path.Base(f.Path)) {
				containers++
			} else {
				composes++
			}
			for _, img := range f.Images {
				switch {
				case img.Skip == discover.SkipLocal:
					local[img.Ref] = true
				case strings.HasPrefix(img.Skip, discover.SkipUnresolved):
					out = append(out, report.File{Location: "source", Path: f.Path, Ecosystem: f.Ecosystem, Packages: -1, Warn: true,
						Note: "base image " + img.Ref + " has no default: not checked"})
				}
			}
		case f.CoveredBy != "":
			// Shown on its lockfile's line.
		case f.Lockfile || counts[f.Path] > 0:
			rf := report.File{Location: "source", Path: f.Path, Ecosystem: f.Ecosystem, Packages: counts[f.Path]}
			var notes []string
			if n := testOnly[f.Path]; n > 0 {
				notes = append(notes, fmt.Sprintf("%d more for %s only, not shipped", n, testUse(f.Ecosystem)))
			}
			var manifests, sums []string
			for _, c := range pins[f.Path] {
				if strings.HasSuffix(c, ".sum") {
					sums = append(sums, c) // go.sum holds checksums, not versions
				} else {
					manifests = append(manifests, c)
				}
			}
			if len(manifests) > 0 {
				notes = append(notes, "pins "+listPaths(f.Path, manifests))
			}
			if len(sums) > 0 {
				notes = append(notes, "checksums in "+listPaths(f.Path, sums))
			}
			if len(f.Unpinned) > 0 {
				// Syft drops requirements without a version; count them too.
				rf.Packages = max(rf.Packages, f.Declared)
				rf.Warn = true
				notes = append(notes, fmt.Sprintf("%d not pinned, versions chosen at install time: %s", len(f.Unpinned), listNames(f.Unpinned)))
			}
			rf.Note = strings.Join(notes, " · ")
			out = append(out, rf)
		default:
			rf := report.File{Location: "source", Path: f.Path, Ecosystem: f.Ecosystem, Packages: -1}
			switch {
			case f.Declared > 0:
				rf.Packages, rf.Warn = f.Declared, true
				rf.Note = "no lockfile: versions chosen at install time, not checked"
			case f.Declared == 0:
				rf.Note = "no dependencies"
			case f.Ecosystem == discover.Go:
				rf.Note = "Go workspace; its modules are read"
			default:
				rf.Note = "not read"
			}
			out = append(out, rf)
		}
	}
	// Files Syft read that discover does not know, such as other lockfiles.
	var extra []string
	for f := range ecosystems {
		if !known[f] {
			extra = append(extra, f)
		}
	}
	sort.Strings(extra)
	for _, f := range extra {
		out = append(out, report.File{Location: "source", Path: f, Ecosystem: ecosystems[f], Packages: counts[f]})
	}
	for _, b := range bases {
		rf := report.File{Location: "source", Path: b.Ref, Ecosystem: "image", Packages: b.Packages, Note: "base image of " + listPaths("", b.Files)}
		if b.Err != nil {
			rf.Packages, rf.Warn = -1, true
			rf.Note = "could not be read: " + b.Err.Error()
			if b.builtLocally() {
				rf.Warn = false
				rf.Note = "not in a registry, probably built locally · used by " + listPaths("", b.Files)
			}
		}
		out = append(out, rf)
	}
	if containers+composes > 0 {
		var what []string
		if containers > 0 {
			what = append(what, display.Plural(containers, "Containerfiles"))
		}
		if composes > 0 {
			what = append(what, display.Plural(composes, "compose files"))
		}
		note := display.Plural(len(bases), "base images") + " read"
		if len(local) > 0 {
			note += " · " + display.Plural(len(local), "images") + " built locally"
		}
		out = append(out, report.File{Location: "source", Path: strings.Join(what, ", "), Ecosystem: discover.Container, Packages: -1, Note: note})
	}
	return out
}

// listPaths names up to three paths, relative to the directory of base when
// they are in it or below it, and how many more there are.
func listPaths(base string, paths []string) string {
	dir := path.Dir(base)
	var names []string
	for _, p := range paths {
		if base != "" && dir != "." {
			p = strings.TrimPrefix(p, dir+"/")
		}
		names = append(names, p)
	}
	return listNames(names)
}

func listNames(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:3], ", ") + fmt.Sprintf(" and %d more", len(names)-3)
}
