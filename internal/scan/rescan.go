package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"
)

// RescanResult is what a rescan matched and changed.
type RescanResult struct {
	Releases    int // releases whose inventories were matched
	Inventories int // inventories matched
	Unchanged   int // inventories already matched with this data, or with newer data meanwhile
	New         int
	Gone        int
	Added       []findings.Finding // new findings, with Inventory set
	Warnings    []string
	Failures    []string
}

// rescanGroup is the inventories of one product, or the images saved outside
// any release.
type rescanGroup struct {
	name     string
	releases int
	ids      []string
	task     *display.Task
	done     int
	ch       store.Change
	failed   []string
}

// Rescan matches every saved inventory that was not yet matched with the newest
// data, per product in parallel, and updates the findings history.
func Rescan(ctx context.Context, env *Env, d *Data) (*RescanResult, error) {
	invs, err := env.Store.Inventories(ctx)
	if err != nil {
		return nil, err
	}
	res := &RescanResult{}
	if invs, res.Failures, err = indexArchive(ctx, env, invs); err != nil {
		return nil, err
	}
	releases, err := env.Store.Releases(ctx)
	if err != nil {
		return nil, err
	}
	matchedWith, err := env.Store.MatchedWith(ctx)
	if err != nil {
		return nil, err
	}
	key := store.DataKey(d.Snapshot)
	groups, order := groupInventories(invs, releases)
	var jobs []job
	for _, name := range order {
		g := groups[name]
		var todo []string
		for _, id := range g.ids {
			if matchedWith[id] == key {
				res.Unchanged++
				continue
			}
			todo = append(todo, id)
		}
		g.ids = todo
		if len(todo) == 0 {
			continue
		}
		res.Releases += g.releases
		g.task = env.Display.Task("rescan:"+name, name)
		g.task.Progress(0, len(todo), "inventories")
		for _, id := range todo {
			jobs = append(jobs, job{group: g, id: id})
		}
	}
	if len(jobs) == 0 {
		return res, nil
	}
	var mu sync.Mutex
	err = parallel(ctx, len(jobs), func(i int) error {
		j := jobs[i]
		ch, warnings, err := rescanOne(ctx, env, d, j.id)
		mu.Lock()
		defer mu.Unlock()
		g := j.group
		g.done++
		res.Warnings = append(res.Warnings, warnings...)
		switch {
		case err != nil:
			g.failed = append(g.failed, err.Error())
			res.Failures = append(res.Failures, fmt.Sprintf("%s: %v", j.id, err))
		case ch.Stale:
			res.Unchanged++
		default:
			res.Inventories++
			g.ch.New += ch.New
			g.ch.Gone += ch.Gone
			g.ch.Reopened += ch.Reopened
			res.New += ch.New
			res.Gone += ch.Gone
			for _, f := range ch.Added {
				f.Inventory = j.id
				res.Added = append(res.Added, f)
			}
		}
		g.task.Progress(g.done, len(g.ids), "inventories")
		if g.done == len(g.ids) {
			finishGroup(g)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(res.Warnings)
	res.Warnings = uniq(res.Warnings)
	report.Sort(res.Added)
	return res, nil
}

// indexArchive lists in the store each inventory of the archive that invs,
// the store's list, lacks, and returns the whole list with the inventories
// it could not read. A scan stopped between saving an inventory to the
// archive and listing it in the store left it out, and rescan reads only
// the store's list.
func indexArchive(ctx context.Context, env *Env, invs []store.Inventory) ([]store.Inventory, []string, error) {
	known := map[string]bool{} // archive directories and ids the store lists
	for _, inv := range invs {
		known[inv.Path], known[inv.ID] = true, true
	}
	var manifests []string
	for _, pattern := range []string{"images/*", "artifacts/*", "*/commits/*"} {
		found, err := filepath.Glob(filepath.Join(env.Archive.Dir(), pattern, inventory.ManifestFile))
		if err != nil {
			return nil, nil, fmt.Errorf("list the archive %s: %w", tildePath(env.Archive.Dir()), err)
		}
		manifests = append(manifests, found...)
	}
	var failures []string
	for _, path := range manifests {
		dir := filepath.Dir(path)
		rel, err := filepath.Rel(env.Archive.Dir(), dir)
		if err != nil {
			return nil, nil, fmt.Errorf("list the archive: %w", err)
		}
		// A directory starting with a dot is an inventory still being written.
		if known[rel] || strings.HasPrefix(filepath.Base(dir), ".") {
			continue
		}
		m, err := archivedManifest(env.Archive, path)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", tildePath(dir), err))
			continue
		}
		if known[m.ID] {
			continue
		}
		inv := indexRow(m, env.Archive)
		if err := env.Store.SaveInventory(ctx, inv); err != nil {
			return nil, nil, err
		}
		slog.Debug("listed an archived inventory the store lacked", "inventory", m.ID, "dir", dir)
		invs = append(invs, inv)
	}
	return invs, failures, nil
}

// archivedManifest reads the manifest file at path through the archive, which
// checks that the inventory is where its id says.
func archivedManifest(archive *inventory.Archive, path string) (*inventory.Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read inventory manifest: %w", err)
	}
	var head struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	m, err := archive.Read(head.ID)
	if err != nil {
		return nil, err
	}
	if m == nil || m.Dir != filepath.Dir(path) {
		return nil, fmt.Errorf("the manifest names inventory %q, which belongs elsewhere in the archive", head.ID)
	}
	return m, nil
}

type job struct {
	group *rescanGroup
	id    string
}

func finishGroup(g *rescanGroup) {
	text := display.Plural(len(g.ids), "inventories")
	if g.releases > 0 {
		text = display.Plural(g.releases, "releases") + " · " + text
	}
	fields := []any{"releases", g.releases, "inventories", len(g.ids), "new", g.ch.New, "gone", g.ch.Gone, "reopened", g.ch.Reopened}
	if g.ch.New+g.ch.Gone+g.ch.Reopened == 0 {
		text += " · no change"
	} else {
		text += fmt.Sprintf(" · +%s · %d gone", display.Plural(g.ch.New, "findings"), g.ch.Gone)
		if g.ch.Reopened > 0 {
			text += fmt.Sprintf(" · %d reopened", g.ch.Reopened)
		}
	}
	if len(g.failed) > 0 {
		g.task.Fail(fmt.Errorf("%d of %d inventories failed: %s", len(g.failed), len(g.ids), g.failed[0]), "", fields...)
		return
	}
	g.task.Done(text, fields...)
}

// groupInventories assigns each inventory to the first product whose releases or
// commits hold it; images outside any release form the group "Images".
func groupInventories(invs []store.Inventory, releases []store.Release) (map[string]*rescanGroup, []string) {
	groups := map[string]*rescanGroup{}
	var order []string
	owner := map[string]string{}
	group := func(name string) *rescanGroup {
		g := groups[name]
		if g == nil {
			g = &rescanGroup{name: name}
			groups[name] = g
			order = append(order, name)
		}
		return g
	}
	for _, r := range releases {
		g := group(r.Product)
		g.releases++
		for _, id := range sortedValues(r.Inventories) {
			if _, ok := owner[id]; !ok {
				owner[id] = r.Product
				g.ids = append(g.ids, id)
			}
		}
	}
	for _, inv := range invs {
		if _, ok := owner[inv.ID]; ok {
			continue
		}
		name := inv.Product
		if name == "" {
			name = "Images"
		}
		owner[inv.ID] = name
		g := group(name)
		g.ids = append(g.ids, inv.ID)
	}
	sort.SliceStable(order, func(i, j int) bool {
		if (order[i] == "Images") != (order[j] == "Images") {
			return order[j] == "Images"
		}
		return order[i] < order[j]
	})
	return groups, order
}

func sortedValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func rescanOne(ctx context.Context, env *Env, d *Data, id string) (store.Change, []string, error) {
	m, err := rescanManifest(ctx, env, id)
	if err != nil {
		return store.Change{}, nil, err
	}
	u, err := unitFromManifest(m)
	if err != nil {
		return store.Change{}, nil, err
	}
	res, err := d.match(ctx, u)
	if err != nil {
		return store.Change{}, nil, err
	}
	ch, err := env.Store.RecordFindings(ctx, m.ID, d.Snapshot, res.Result.Findings)
	return ch, res.Warnings, err
}

// rescanManifest reads a saved inventory to match again, under the name its
// findings were last recorded under. The manifest keeps the name of the scan
// that saved it, and a later scan may have named the image otherwise.
func rescanManifest(ctx context.Context, env *Env, id string) (*inventory.Manifest, error) {
	m, err := env.Archive.Read(id)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("inventory %s is in the index but not in the archive %s", id, tildePath(env.Archive.Dir()))
	}
	location, err := env.Store.Location(ctx, id)
	if err != nil {
		return nil, err
	}
	if location != "" {
		m.Location = location
	}
	return m, nil
}
