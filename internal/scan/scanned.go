package scan

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"
)

// packageFiles lists the files of one inventory that packages were found in,
// for the report's Scanned section: an RPM database, each Go binary, each
// lockfile, each npm package.json and each Python package's metadata
// directory, with how many packages each holds. A Go binary's standard
// library counts among its Go packages. The files of one RPM's language
// packages share a line that names the RPM: Fedora's nodejs22-npm bundles
// hundreds of npm packages, each with its own package.json. kind is the
// inventory's kind: the paths of a source inventory are relative to the
// repository.
func packageFiles(location, kind string, pkgs []inventory.Package, thirdParty []report.ThirdPartyRPM) []report.File {
	// The packages of a third-party RPM are matched as any package: no
	// distribution's data names the RPM.
	third := map[string]bool{}
	for _, t := range thirdParty {
		third[t.Name] = true
	}
	type key struct{ eco, path string }
	type tally struct {
		all, rpm, notShipped int
		rpms                 map[string]bool // the RPMs that own its packages
	}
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
				t = &tally{rpms: map[string]bool{}}
				byFile[k] = t
			}
			t.all++
			switch {
			case p.RPM != "":
				t.rpm++
				t.rpms[p.RPM] = true
			case !p.Shipped:
				t.notShipped++
			}
		}
	}
	var out []report.File
	// One line for the files of one RPM, outside Go: govulncheck still checks
	// each Go binary, so each keeps its line.
	type group struct{ eco, rpm string }
	groups := map[group][]key{}
	for k, t := range byFile {
		if k.path != "" && k.eco != inventory.Go && t.rpm == t.all && len(t.rpms) == 1 {
			g := group{k.eco, slices.Collect(maps.Keys(t.rpms))[0]}
			groups[g] = append(groups[g], k)
		}
	}
	for g, keys := range groups {
		if len(keys) < 2 {
			continue
		}
		f := report.File{Location: location, Ecosystem: g.eco, Files: len(keys)}
		var paths []string
		for _, k := range keys {
			f.Packages += byFile[k].all
			paths = append(paths, k.path)
			delete(byFile, k)
		}
		dir := commonDir(paths)
		f.Path, f.Dir = strings.TrimSuffix(dir, "/")+"/", path.Dir(dir)
		f.Note = fmt.Sprintf("%s files of the RPM %s: only the RPM is checked", display.Count(len(keys)), g.rpm)
		if third[g.rpm] {
			f.Note = fmt.Sprintf("%s files of the third-party RPM %s: checked like any other, because no distribution's data covers it", display.Count(len(keys)), g.rpm)
		}
		out = append(out, f)
	}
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
		if len(t.rpms) > 0 && !slices.ContainsFunc(slices.Collect(maps.Keys(t.rpms)), func(r string) bool { return !third[r] }) {
			checked = "checked like any other, because no distribution's data covers it"
		}
		var notes []string
		switch {
		case t.rpm == t.all:
			notes = append(notes, "belongs to "+rpmNames(t.rpms)+": "+checked)
		case t.rpm > 0:
			notes = append(notes, fmt.Sprintf("%d belong to %s: %s", t.rpm, rpmNames(t.rpms), checked))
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

// rpmNames names the RPMs of a set: "the RPM podman", or "the RPMs a, b".
func rpmNames(set map[string]bool) string {
	names := slices.Sorted(maps.Keys(set))
	if len(names) == 1 {
		return "the RPM " + names[0]
	}
	return "the RPMs " + strings.Join(names, ", ")
}

// commonDir is the deepest directory that holds every path.
func commonDir(paths []string) string {
	dir := path.Dir(paths[0])
	for _, p := range paths[1:] {
		for dir != "/" && dir != "." && !strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/") {
			dir = path.Dir(dir)
		}
	}
	return dir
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
	r := report.Root{Location: m.Location, Kind: m.Kind, Read: m.Location, SBOM: report.SBOMArchive, Key: m.ID, Archive: tildePath(m.Dir)}
	if !m.Created.IsZero() {
		r.Saved = m.Created.UTC().Format(time.DateOnly)
	}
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

// read records a place the scan read, the files it found packages in and
// every package, with the software vsec found inside its third-party RPMs,
// unless the scan recorded them itself, as a directory scan records its
// lockfiles and what git ignores.
func (o *Outcome) read(r report.Root, kind string, pkgs, inside []inventory.Package, tp []report.ThirdPartyRPM) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if i := slices.IndexFunc(o.Roots, func(x report.Root) bool { return x.Location == r.Location }); i < 0 {
		o.Roots = append(o.Roots, r)
	} else if o.Roots[i].SBOM == "" {
		// A directory scan names its place itself, before matching says
		// where its SBOM came from.
		o.Roots[i].SBOM, o.Roots[i].Saved, o.Roots[i].Key, o.Roots[i].Archive = r.SBOM, r.Saved, r.Key, r.Archive
	}
	if o.Versions == nil {
		o.Versions = report.Versions{}
	}
	o.Versions.Add(pkgs)
	if !slices.ContainsFunc(o.Files, func(f report.File) bool { return f.Location == r.Location }) {
		o.Files = append(o.Files, packageFiles(r.Location, kind, pkgs, tp)...)
		o.Files = append(o.Files, thirdPartyFiles(tp)...)
		o.ThirdParty = append(o.ThirdParty, tp...)
	}
	if !slices.ContainsFunc(o.Packages, func(p report.Installed) bool { return p.Location == r.Location }) {
		o.Packages = append(o.Packages, installedOf(r.Location, kind, slices.Concat(pkgs, inside))...)
	}
}

// installedOf lists the packages of one inventory for the HTML report's
// Packages section, each with the files it was read from as the Scanned
// section names them. kind is the inventory's kind: the paths of a source
// inventory are relative to the repository.
func installedOf(location, kind string, pkgs []inventory.Package) []report.Installed {
	out := make([]report.Installed, 0, len(pkgs))
	for _, p := range pkgs {
		version := p.Version
		if p.Epoch != nil && *p.Epoch != 0 {
			version = fmt.Sprintf("%d:%s", *p.Epoch, version)
		}
		out = append(out, report.Installed{Location: location, Ecosystem: p.Ecosystem, Name: p.Name, Version: version,
			Files: packagePaths(p, kind), RPM: p.RPM, Dev: !p.Shipped, NeededBy: p.NeededBy})
	}
	return out
}

// thirdPartyRPMs summarises the third-party RPMs of the inventory at
// location for the report; unread says why what is inside them was not
// read, when t is marked so.
func thirdPartyRPMs(location string, t inventory.ThirdParty, unread string, pkgs []inventory.Package) []report.ThirdPartyRPM {
	owned := map[string]int{}
	ecosystems := map[string]map[string]bool{}
	for _, p := range pkgs {
		if p.RPM == "" {
			continue
		}
		owned[p.RPM]++
		if ecosystems[p.RPM] == nil {
			ecosystems[p.RPM] = map[string]bool{}
		}
		eco := p.Ecosystem
		if eco == inventory.GoStdlib {
			eco = inventory.Go
		}
		ecosystems[p.RPM][eco] = true
	}
	var out []report.ThirdPartyRPM
	for _, r := range t.RPMs {
		rpm := report.ThirdPartyRPM{Location: location, Name: r.Name, Version: r.Version, Vendor: r.Vendor, Distro: t.Vendor,
			Owned: owned[r.Name], OwnedIn: slices.Sorted(maps.Keys(ecosystems[r.Name]))}
		if t.Unread {
			rpm.Unread = cmp.Or(unread, "vsec did not read it")
		}
		for _, in := range r.Inside {
			name := in.Name + " " + in.Version
			if len(in.CPEs) > 0 {
				rpm.Checked = append(rpm.Checked, name)
			} else {
				rpm.NoData = append(rpm.NoData, name)
			}
		}
		out = append(out, rpm)
	}
	return out
}

func (u unit) thirdParty() []report.ThirdPartyRPM {
	return thirdPartyRPMs(u.Location, u.ThirdParty, u.Unread, u.Packages)
}

func thirdPartyFiles(tp []report.ThirdPartyRPM) []report.File {
	out := make([]report.File, len(tp))
	for i, t := range tp {
		out[i] = t.File()
	}
	return out
}

// Scanned is what the inventories of a saved release read: the places, the
// files packages were found in and every package.
type Scanned struct {
	Roots    []report.Root
	Files    []report.File
	Packages []report.Installed
}

// ReleaseScannedOf returns what the inventories of the saved release r read,
// for the Scanned and Packages sections of its report, each under the name r
// gives it, as its findings are (store.ReleaseFindings): the manifest keeps
// the name of the scan that saved it.
func ReleaseScannedOf(ctx context.Context, archive *inventory.Archive, r *store.Release) (Scanned, error) {
	names := r.Names()
	return releaseScanned(ctx, archive, slices.Sorted(maps.Keys(names)), names)
}

// releaseScanned reads each inventory's SBOM, several at a time; names
// replaces the name of an inventory, by id.
func releaseScanned(ctx context.Context, archive *inventory.Archive, ids []string, names map[string]string) (Scanned, error) {
	roots := make([]report.Root, len(ids))
	files := make([][]report.File, len(ids))
	installed := make([][]report.Installed, len(ids))
	err := parallel(ctx, len(ids), func(i int) error {
		m, err := archive.Read(ids[i])
		if err != nil {
			return err
		}
		if m == nil {
			return fmt.Errorf("inventory %s is not in the archive", ids[i])
		}
		if name := names[m.ID]; name != "" {
			m.Location = name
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
		tp, err := manifestThirdParty(m, s)
		if err != nil {
			return err
		}
		roots[i] = rootOf(m)
		rpms := thirdPartyRPMs(m.Location, tp, unreadReason(m), pkgs)
		files[i] = append(packageFiles(m.Location, m.Kind, pkgs, rpms), thirdPartyFiles(rpms)...)
		installed[i] = installedOf(m.Location, m.Kind, slices.Concat(pkgs, tp.Packages()))
		return nil
	})
	if err != nil {
		return Scanned{}, err
	}
	return Scanned{Roots: roots, Files: slices.Concat(files...), Packages: slices.Concat(installed...)}, nil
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
