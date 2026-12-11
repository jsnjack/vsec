package scan

import (
	"context"
	"fmt"
	"sort"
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
	Unchanged   int // inventories already matched with this data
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
	releases, err := env.Store.Releases(ctx)
	if err != nil {
		return nil, err
	}
	matchedWith, err := env.Store.MatchedWith(ctx)
	if err != nil {
		return nil, err
	}
	key := store.DataKey(d.Snapshot)
	res := &RescanResult{}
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
		if err != nil {
			g.failed = append(g.failed, err.Error())
			res.Failures = append(res.Failures, fmt.Sprintf("%s: %v", j.id, err))
		} else {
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
