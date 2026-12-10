package scan

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
)

// packageFiles lists the files of one inventory that packages were found in,
// for the report's Scanned section: an RPM database, each Go binary, each
// lockfile, each npm package.json and each Python package's metadata
// directory, with how many packages each holds. A Go binary's standard
// library counts among its Go packages. kind is the inventory's kind: the
// paths of a source inventory are relative to the repository.
func packageFiles(location, kind string, pkgs []inventory.Package) []report.File {
	type key struct{ eco, path string }
	type tally struct{ all, rpm, notShipped int }
	byFile := map[key]*tally{}
	for _, p := range pkgs {
		eco := p.Ecosystem
		if eco == inventory.GoStdlib {
			eco = inventory.Go
		}
		paths := packagePaths(p, kind)
		if len(paths) == 0 {
			paths = []string{""}
		}
		for _, f := range paths {
			k := key{eco, f}
			t := byFile[k]
			if t == nil {
				t = &tally{}
				byFile[k] = t
			}
			t.all++
			switch {
			case p.OwnedByRPM:
				t.rpm++
			case !p.Shipped:
				t.notShipped++
			}
		}
	}
	out := make([]report.File, 0, len(byFile))
	for k, t := range byFile {
		f := report.File{Location: location, Ecosystem: k.eco, Path: k.path, Dir: holdingDir(k.path), Packages: t.all}
		if f.Path == "" {
			f.Path = "no file recorded"
		}
		// Merging drops Grype's matches of a package an RPM owns; govulncheck
		// still checks a Go binary.
		checked := "only the RPM is checked"
		if k.eco == inventory.Go {
			checked = "only govulncheck checks it"
		}
		var notes []string
		switch {
		case t.rpm == t.all:
			notes = append(notes, "belongs to an RPM: "+checked)
		case t.rpm > 0:
			notes = append(notes, fmt.Sprintf("%d belong to RPMs: %s", t.rpm, checked))
		}
		if t.notShipped > 0 {
			notes = append(notes, fmt.Sprintf("%d for development or tests only, not shipped", t.notShipped))
		}
		f.Note = strings.Join(notes, " · ")
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// packagePaths returns the files p was found in, each once: absolute in an
// image or on a host, relative in a source inventory. A distribution package
// is named by its package database alone, not by the file list and copyright
// file Syft records too, and a Python package by its metadata directory, not
// by each file in it.
func packagePaths(p inventory.Package, kind string) []string {
	out := make([]string, 0, len(p.Paths))
	for _, f := range p.Paths {
		f = "/" + strings.TrimPrefix(f, "/")
		if p.Ecosystem == inventory.Python {
			if dir := path.Dir(f); strings.HasSuffix(dir, ".dist-info") || strings.HasSuffix(dir, ".egg-info") {
				f = dir
			}
		}
		if kind == inventory.KindSource {
			f = strings.TrimPrefix(f, "/")
		}
		out = append(out, f)
	}
	if dbs := slices.DeleteFunc(slices.Clone(out), func(f string) bool { return !packageDB.MatchString(f) }); len(dbs) > 0 {
		out = dbs
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// packageDB matches the files a distribution lists its installed packages in:
// the RPM database, dpkg's status file or directory, apk's database.
var packageDB = regexp.MustCompile(`^/(var/lib/rpm|usr/lib/sysimage/rpm)/[^/]+$|^/var/lib/dpkg/status(\.d/[^/]+)?$|^/lib/apk/db/installed$`)

// holdingDir is the directory a file is listed under: the node_modules or
// site-packages directory that holds its package, or its own directory.
func holdingDir(p string) string {
	for _, d := range []string{"/node_modules/", "/site-packages/", "/dist-packages/"} {
		if i := strings.LastIndex(p, d); i >= 0 {
			return p[:i+len(d)-1]
		}
	}
	if dir := path.Dir(p); dir != "." {
		return dir
	}
	return ""
}

// rootOf describes a saved inventory as a place the scan read.
func rootOf(m *inventory.Manifest) report.Root {
	r := report.Root{Location: m.Location, Kind: m.Kind, Read: m.Location}
	ref := ""
	if len(m.Refs) > 0 {
		ref = m.Refs[0]
	}
	switch {
	case m.Kind == inventory.KindSource && m.Commit != "":
		r.Read = m.Product + " at commit " + m.Commit[:min(7, len(m.Commit))]
	case m.Kind == inventory.KindImage && ref != "":
		r.Read = ref + " · " + shortDigest(m.Digest)
	case ref != "":
		r.Read = ref
	}
	return r
}

// read records a place the scan read and the files it found packages in,
// unless the scan recorded them itself, as a directory scan records its
// lockfiles and what git ignores.
func (o *Outcome) read(r report.Root, kind string, pkgs []inventory.Package) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !slices.ContainsFunc(o.Roots, func(x report.Root) bool { return x.Location == r.Location }) {
		o.Roots = append(o.Roots, r)
	}
	if !slices.ContainsFunc(o.Files, func(f report.File) bool { return f.Location == r.Location }) {
		o.Files = append(o.Files, packageFiles(r.Location, kind, pkgs)...)
	}
}

// ReleaseScanned returns what the saved inventories ids read, for the
// Scanned section of a saved release's report. It reads each inventory's
// SBOM, several at a time.
func ReleaseScanned(ctx context.Context, archive *inventory.Archive, ids []string) ([]report.Root, []report.File, error) {
	roots := make([]report.Root, len(ids))
	files := make([][]report.File, len(ids))
	err := parallel(ctx, len(ids), func(i int) error {
		m, err := archive.Read(ids[i])
		if err != nil {
			return err
		}
		if m == nil {
			return fmt.Errorf("inventory %s is not in the archive", ids[i])
		}
		data, err := m.File(inventory.SBOMFile)
		if err != nil {
			return err
		}
		s, err := engine.ReadSBOM(strings.NewReader(string(data)))
		if err != nil {
			return fmt.Errorf("read SBOM of %s: %w", m.ID, err)
		}
		pkgs := s.Packages()
		markTestOnly(pkgs, m.TestOnly)
		roots[i] = rootOf(m)
		files[i] = packageFiles(m.Location, m.Kind, pkgs)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return roots, slices.Concat(files...), nil
}

// shownPaths writes Syft exclusion patterns as the paths they skip, for the
// Scanned section: ./var/cache as /var/cache under root /, **/node_modules
// as "node_modules anywhere". .git directories are left out: no scan reads
// them.
func shownPaths(root string, patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = globEscape.ReplaceAllString(p, "$1")
		if path.Base(p) == ".git" {
			continue
		}
		switch {
		case strings.HasPrefix(p, "**/"):
			out = append(out, strings.TrimPrefix(p, "**/")+" anywhere")
		case root == "/":
			out = append(out, "/"+strings.TrimPrefix(p, "./"))
		default:
			out = append(out, strings.TrimPrefix(p, "./"))
		}
	}
	return out
}

// globEscape matches a character escaped in a Syft exclusion pattern.
var globEscape = regexp.MustCompile(`\\(.)`)
