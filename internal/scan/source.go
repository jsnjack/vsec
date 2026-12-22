package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/govuln"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/vendored"
	"golang.org/x/mod/modfile"
)

// sourceInventory is a catalogued source tree, ready to match and to save.
type sourceInventory struct {
	unit     unit
	files    map[string][]byte
	lockfile int
	modules  int
	warnings []string
}

// takeSource catalogues the files of a source tree: its lockfiles through Syft,
// each Go module through govulncheck's source mode, and the vendored entries.
// Packages a file lists only for development and tests are labelled not shipped.
func takeSource(ctx context.Context, env *Env, d *Data, root string, t tree, product config.Product, task *display.Task) (*sourceInventory, error) {
	task.Status("cataloguing")
	s, devOnly, err := engine.CatalogDir(ctx, root, t.exclude, env.Version)
	if err != nil {
		return nil, err
	}
	var sbom bytes.Buffer
	if err := s.Write(&sbom); err != nil {
		return nil, err
	}
	src := &sourceInventory{files: map[string][]byte{inventory.SBOMFile: sbom.Bytes()}}
	pkgs := s.Packages()
	testOnly := append(goTestOnly(root, pkgs), devOnly...)
	markTestOnly(pkgs, testOnly)
	lockfiles := map[string]bool{}
	var modules []string
	for _, p := range pkgs {
		for _, f := range p.Paths {
			lockfiles[f] = true
			if p.Ecosystem == inventory.Go && path.Base(f) == "go.mod" {
				modules = append(modules, path.Dir(f))
			}
		}
	}
	modules = uniq(modules)
	src.lockfile, src.modules = len(lockfiles), len(modules)
	res, err := vendored.Check(root, t.files, product.Vendored)
	if err != nil {
		return nil, err
	}
	src.warnings = append(src.warnings, res.Warnings...)
	goFindings, err := sourceGovuln(ctx, d, root, modules, task)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(goFindings)
	if err != nil {
		return nil, fmt.Errorf("encode govulncheck results: %w", err)
	}
	src.files[inventory.GovulncheckFile] = data
	src.unit = unit{
		Kind:       inventory.KindSource,
		Location:   "source",
		SBOM:       sbom.Bytes(),
		Packages:   pkgs,
		Source:     goFindings,
		Vendored:   vendored.Packages(product.Vendored),
		NotShipped: product.NotShipped,
		TestOnly:   testOnly,
	}
	return src, nil
}

// goTestOnly lists the Go modules Syft found under a go.mod that does not
// require them. Syft loads a module's packages with their tests, which brings in
// modules no build links, such as the test dependencies of dependencies; go.mod
// requires every module a build of the main module needs.
func goTestOnly(root string, pkgs []inventory.Package) []inventory.ModuleRef {
	required := map[string]map[string]bool{} // go.mod → module paths it needs
	var out []inventory.ModuleRef
	for _, p := range pkgs {
		if p.Ecosystem != inventory.Go {
			continue
		}
		for _, f := range p.Paths {
			if path.Base(f) != "go.mod" {
				continue
			}
			req, ok := required[f]
			if !ok {
				req = goModRequires(filepath.Join(root, filepath.FromSlash(f)))
				required[f] = req
			}
			if req != nil && !req[p.Name] {
				out = append(out, inventory.ModuleRef{File: f, Ecosystem: inventory.Go, Module: p.Name, Version: p.Version})
			}
		}
	}
	return out
}

// goModRequires returns the module paths a go.mod names: its own, the modules
// it requires and their replacements; nil when it cannot be read.
func goModRequires(file string) map[string]bool {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	mf, err := modfile.Parse(file, data, nil)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	if mf.Module != nil {
		out[mf.Module.Mod.Path] = true
	}
	for _, r := range mf.Require {
		out[r.Mod.Path] = true
	}
	for _, r := range mf.Replace {
		if out[r.Old.Path] {
			out[r.New.Path] = true
		}
	}
	return out
}

// markTestOnly labels the packages that every file lists only for development
// and tests as not shipped.
func markTestOnly(pkgs []inventory.Package, refs []inventory.ModuleRef) {
	if len(refs) == 0 {
		return
	}
	set := map[inventory.ModuleRef]bool{}
	for _, r := range refs {
		set[r] = true
	}
	for i, p := range pkgs {
		if len(p.Paths) == 0 {
			continue
		}
		all := true
		for _, f := range p.Paths {
			if !set[inventory.ModuleRef{File: f, Ecosystem: p.Ecosystem, Module: p.Name, Version: p.Version}] {
				all = false
				break
			}
		}
		if all {
			pkgs[i].Shipped = false
		}
	}
}

// sourceSlot lets one source-mode govulncheck run at a time in the process, also
// when vsec diff reads two commits. A run holds the types, SSA form and call
// graph of a module and everything it imports, up to 2 GB for a service of 100
// dependencies, and uses every CPU by itself.
var sourceSlot = make(chan struct{}, 1)

// sourceGCPercent is GOGC while a module is checked: most of the heap is live
// then, so the default of 100 lets it grow to twice what the check needs.
const sourceGCPercent = 50

// withSourceSlot runs fn alone among source-mode runs, with a tighter garbage
// collector unless the user set GOGC.
func withSourceSlot(ctx context.Context, fn func() error) error {
	select {
	case sourceSlot <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-sourceSlot }()
	if os.Getenv("GOGC") == "" {
		// The setting is the process's; the slot keeps runs from restoring
		// each other's.
		defer debug.SetGCPercent(debug.SetGCPercent(sourceGCPercent))
	}
	return fn()
}

// sourceGovuln runs govulncheck on each Go module, one at a time. It needs the go
// command and the modules' dependencies. A module it cannot check fails the
// inventory: saved without its results, the commit would lack for good the GO
// ids only govulncheck finds and every "not affected" label.
func sourceGovuln(ctx context.Context, d *Data, root string, modules []string, task *display.Task) ([]findings.Finding, error) {
	if len(modules) == 0 {
		return nil, nil
	}
	if _, err := exec.LookPath("go"); err != nil {
		return nil, datasync.WithFix(fmt.Errorf("govulncheck cannot check %s (%s): no go command", display.Plural(len(modules), "Go modules"), strings.Join(modules, ", ")),
			"install Go and put the go command on PATH")
	}
	var out []findings.Finding
	var errs []error
	task.Progress(0, len(modules), "Go modules")
	for i, m := range modules {
		dir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(m, "/")))
		var fs []findings.Finding
		err := withSourceSlot(ctx, func() (err error) {
			fs, err = govuln.ScanSource(ctx, d.GoDB, dir)
			return err
		})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		task.Progress(i+1, len(modules), "Go modules")
		if err != nil {
			errs = append(errs, fmt.Errorf("govulncheck %s: %w", m, err))
			continue
		}
		for i := range fs {
			fs[i].Location, fs[i].Paths = "source", []string{path.Join(m, "go.mod")}
		}
		out = append(out, fs...)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

func uniq(list []string) []string {
	set := map[string]bool{}
	var out []string
	for _, s := range list {
		if !set[s] {
			set[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// sourceText summarises a source inventory for its display line.
func sourceText(src *sourceInventory) (string, []any) {
	pkgs := 0 // shipped, as the Scanned section counts them
	for _, p := range src.unit.Packages {
		if p.Shipped {
			pkgs++
		}
	}
	text := display.Plural(src.lockfile, "lockfiles") + " · " + display.Plural(pkgs, "packages")
	if src.modules > 0 {
		text += " · " + display.Plural(src.modules, "Go modules")
	}
	return text, []any{"lockfiles", src.lockfile, "packages", pkgs, "go_modules", src.modules}
}
