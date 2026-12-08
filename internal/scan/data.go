// Package scan runs `secscan scan` and `secscan rescan`: it decides what to
// inventory, takes and saves inventories, matches them, and records the history.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/secscan/internal/config"
	"github.com/jsnjack/secscan/internal/datasync"
	"github.com/jsnjack/secscan/internal/display"
	"github.com/jsnjack/secscan/internal/engine"
	"github.com/jsnjack/secscan/internal/fedora"
	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/govuln"
	"github.com/jsnjack/secscan/internal/inventory"
	"github.com/jsnjack/secscan/internal/registry"
	"github.com/jsnjack/secscan/internal/store"
)

// Workers is how many images are fetched, or inventories matched, at a time.
const Workers = 4

// LayerCacheAge is how long an unused layer stays in the cache.
const LayerCacheAge = 14 * 24 * time.Hour

// Env is what a scan works with.
type Env struct {
	Config   *config.Config
	Store    *store.Store
	Archive  *inventory.Archive
	Registry *registry.Client
	CacheDir string
	Version  string
	Display  *display.Display
	Cwd      string
}

// Data is the vulnerability data of the newest snapshot, opened once per command.
type Data struct {
	Snapshot *store.Snapshot
	Grype    *engine.DB
	Fedora   *fedora.Matcher
	GoDB     string
	store    *store.Store

	mu      sync.Mutex
	missing map[int]bool // Fedora releases without data, reported once
}

// OpenData opens the data of the newest snapshot and refuses data older than the
// configured limit.
func OpenData(ctx context.Context, env *Env) (*Data, error) {
	snap, err := env.Store.LatestSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if snap == nil {
		return nil, datasync.WithFix(errors.New("no vulnerability data yet"), "run secscan update")
	}
	if err := CheckFresh(snap, time.Duration(env.Config.MaxAge), time.Now()); err != nil {
		return nil, err
	}
	if err := fedora.Migrate(ctx, env.Store.DB()); err != nil {
		return nil, fmt.Errorf("prepare Fedora store: %w", err)
	}
	godb, err := govuln.CurrentDB(filepath.Join(env.CacheDir, "govulndb"))
	if err != nil {
		return nil, err
	}
	db, err := engine.OpenDB(engine.DBDir(env.CacheDir))
	if err != nil {
		return nil, err
	}
	return &Data{Snapshot: snap, Grype: db, Fedora: fedora.NewMatcher(env.Store.DB()), GoDB: godb, store: env.Store, missing: map[int]bool{}}, nil
}

// Close closes the Grype database.
func (d *Data) Close() error { return d.Grype.Close() }

// CheckFresh fails when a source was not refreshed within maxAge, or when the
// Grype database itself is older than Grype accepts.
func CheckFresh(snap *store.Snapshot, maxAge time.Duration, now time.Time) error {
	var stale []string
	for _, src := range snap.Sources {
		if src.CheckedAt.IsZero() {
			stale = append(stale, src.Name+" (never updated)")
			continue
		}
		if age := now.Sub(src.CheckedAt); age > maxAge {
			stale = append(stale, fmt.Sprintf("%s (%s old)", src.Name, age.Round(time.Hour)))
		}
		if src.Name == "grype-db" && !src.DataTime.IsZero() && now.Sub(src.DataTime) > engine.MaxDBAge {
			stale = append(stale, fmt.Sprintf("grype-db (built %s ago)", now.Sub(src.DataTime).Round(time.Hour)))
		}
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		return datasync.WithFix(fmt.Errorf("vulnerability data is older than %s: %s", maxAge, strings.Join(stale, ", ")), "run secscan update")
	}
	return nil
}

// goFile is a Go binary or extract on disk and its path in the image.
type goFile struct {
	File string
	Path string
}

// unit is one inventory to match.
type unit struct {
	ID         string // inventory id; "" when not saved
	Location   string
	SBOM       []byte // Syft JSON
	Packages   []inventory.Package
	Distro     inventory.Distro
	GoFiles    []goFile
	Source     []findings.Finding // govulncheck source-mode results
	Vendored   []inventory.Package
	NotShipped []string
}

// matched is the result of matching one unit.
type matched struct {
	Result   findings.Result
	Warnings []string
}

// match runs every matcher on u and merges their findings.
func (d *Data) match(ctx context.Context, u unit) (matched, error) {
	var out matched
	grype, err := d.Grype.MatchJSON(ctx, u.SBOM, u.Location)
	if err != nil {
		return out, err
	}
	in := findings.Input{Inventory: u.ID, Location: u.Location, Packages: u.Packages, Grype: grype, NotShipped: u.NotShipped}
	if u.Distro.ID == "fedora" {
		release, err := strconv.Atoi(u.Distro.Version)
		if err == nil {
			ok, err := d.Fedora.HasData(ctx, release)
			if err != nil {
				return out, err
			}
			if ok {
				in.FedoraData = true
				if in.Fedora, err = d.Fedora.Match(ctx, release, u.Packages, u.Location); err != nil {
					return out, err
				}
			} else if w := d.fedoraMissing(ctx, release); w != "" {
				out.Warnings = append(out.Warnings, w)
			}
		}
	}
	for _, g := range u.GoFiles {
		fs, err := govuln.ScanBinary(ctx, d.GoDB, g.File)
		if err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("govulncheck %s: %v", g.Path, err))
			continue
		}
		for i := range fs {
			fs[i].Location, fs[i].Paths = u.Location, []string{g.Path}
		}
		in.Govuln = append(in.Govuln, fs...)
	}
	in.Govuln = append(in.Govuln, u.Source...)
	if len(u.Vendored) > 0 {
		vf, err := d.Grype.MatchPackages(ctx, u.Vendored, u.Location)
		if err != nil {
			return out, err
		}
		for i := range vf {
			vf[i].Matchers = []string{findings.MatcherVendored}
		}
		in.Grype = append(in.Grype, vf...)
	}
	out.Result = findings.Merge(in)
	return out, nil
}

// fedoraMissing records a Fedora release without data so `update` syncs it, and
// returns the warning the first time.
func (d *Data) fedoraMissing(ctx context.Context, release int) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.missing[release] {
		return ""
	}
	d.missing[release] = true
	if err := d.store.WantFedora(ctx, release); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("Fedora %d: no data yet, Grype's Fedora data used instead; the next secscan update syncs it, and secscan rescan then matches saved inventories again", release)
}

// unitFromManifest reads a saved inventory for matching.
func unitFromManifest(m *inventory.Manifest) (unit, error) {
	u := unit{ID: m.ID, Location: m.Location, Distro: m.Distro, Vendored: m.Vendored, NotShipped: m.NotShipped}
	data, err := m.File(inventory.SBOMFile)
	if err != nil {
		return u, err
	}
	u.SBOM = data
	s, err := engine.ReadSBOM(strings.NewReader(string(data)))
	if err != nil {
		return u, fmt.Errorf("read SBOM of %s: %w", m.ID, err)
	}
	u.Packages = s.Packages()
	for _, name := range m.Extracts() {
		if _, err := m.File(name); err != nil {
			return u, err
		}
		u.GoFiles = append(u.GoFiles, goFile{File: filepath.Join(m.Dir, filepath.FromSlash(name)), Path: m.Binaries[name]})
	}
	if m.Has(inventory.GovulncheckFile) {
		data, err := m.File(inventory.GovulncheckFile)
		if err != nil {
			return u, err
		}
		var fs []findings.Finding
		if err := json.Unmarshal(data, &fs); err != nil {
			return u, fmt.Errorf("read govulncheck results of %s: %w", m.ID, err)
		}
		for i := range fs {
			fs[i].Location = u.Location
		}
		u.Source = fs
	}
	return u, nil
}

// toolVersions records which tools took an inventory.
func toolVersions(version string) map[string]string {
	tools := engine.ToolVersions()
	tools["secscan"] = version
	return tools
}
