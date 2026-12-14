package scan

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/govuln"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/store"
)

// Known is what the vulnerability data holds about one vulnerability,
// whatever a target holds.
type Known struct {
	ID     string   // the id asked about, as vsec writes it
	IDs    []string // it and its aliases in every source, sorted
	Found  bool     // a source has a record of it
	Status string   // the CVE record's state when it is not active, such as findings.StatusAnalyzing
	// Named are the records of every source that name a package or a CPE,
	// without an installed version.
	Named []findings.Record
	// Described carries the vulnerability's severity and details, as the
	// records of its CVE and GitHub ids give them.
	Described findings.Finding
}

// Keep reports whether one of ids is an id of the vulnerability, to choose
// records, matches and findings by.
func (k *Known) Keep(ids []string) bool {
	for _, id := range ids {
		if _, ok := slices.BinarySearch(k.IDs, id); ok {
			return true
		}
	}
	return false
}

// NormalizeID writes a vulnerability id as its database does: CVE, GO and
// PYSEC ids in capitals; a GitHub advisory and a Fedora update with their
// prefix in capitals and the rest, letters and hex digits, in lower case.
func NormalizeID(id string) string {
	id = strings.TrimSpace(id)
	upper := strings.ToUpper(id)
	for _, prefix := range []string{"GHSA-", "FEDORA-"} {
		if strings.HasPrefix(upper, prefix) {
			return prefix + strings.ToLower(id[len(prefix):])
		}
	}
	for _, prefix := range []string{"CVE-", "GO-", "PYSEC-"} {
		if strings.HasPrefix(upper, prefix) {
			return upper
		}
	}
	return id
}

// Lookup finds what the data holds about the vulnerability id names: its
// aliases in Grype's database and the Go vulnerability database, and what
// each source's records name, Fedora's updates included. A Fedora update
// that names CVEs is refused, as it fixes several vulnerabilities; one that
// names none is the vulnerability itself, as findings name it.
func (d *Data) Lookup(ctx context.Context, id string) (*Known, error) {
	id = NormalizeID(id)
	if id == "" || strings.ContainsAny(id, " \t/") {
		return nil, fmt.Errorf("%q is not a vulnerability id; give one such as CVE-2026-12345, GHSA-xxxx-xxxx-xxxx or GO-2026-1234", id)
	}
	if strings.HasPrefix(id, "FEDORA-") {
		cves, _, err := d.Fedora.UpdateCVEs(ctx, id)
		if err != nil {
			return nil, err
		}
		if len(cves) > 0 {
			return nil, datasync.WithFix(fmt.Errorf("%s is a Fedora update that fixes %s: %s", id, display.Plural(len(cves), "vulnerabilities"), strings.Join(cves, ", ")),
				"explain one of them, such as vsec explain "+cves[0])
		}
	}
	k := &Known{ID: id, IDs: []string{id}}
	var goRecords []findings.Record
	// The sources name each other's ids: a GO entry its CVE and GHSA, a GHSA
	// its CVE. Three rounds join a GO id that only its GHSA names.
	for range 3 {
		var err error
		if goRecords, err = govuln.Lookup(d.GoDB, k.IDs); err != nil {
			return nil, err
		}
		grype, err := d.Grype.Lookup(k.IDs)
		if err != nil {
			return nil, err
		}
		ids := slices.Clone(grype.IDs)
		for _, r := range goRecords {
			if more := append([]string{r.ID}, r.Aliases...); findings.CVECount(more) <= 1 {
				ids = append(ids, more...)
			}
		}
		ids = append(ids, k.IDs...)
		slices.Sort(ids)
		ids = slices.Compact(ids)
		k.Found, k.Status, k.Named = grype.Found, grype.Status, grype.Named
		if slices.Equal(ids, k.IDs) {
			break
		}
		k.IDs = ids
	}
	fedoraRecords, err := d.Fedora.Fixes(ctx, k.IDs)
	if err != nil {
		return nil, err
	}
	// Grype's database copies most Go entries: only those it lacks, such as
	// new ones, are named from the Go vulnerability database.
	inGrype := map[string]bool{}
	for _, r := range k.Named {
		for _, id := range append([]string{r.ID}, r.Aliases...) {
			inGrype[id] = true
		}
	}
	for _, r := range goRecords {
		if !inGrype[r.ID] {
			k.Named = append(k.Named, r)
		}
	}
	k.Named = append(k.Named, fedoraRecords...)
	k.Found = k.Found || len(goRecords) > 0 || len(fedoraRecords) > 0
	described := []findings.Finding{{ID: k.ID}}
	for _, id := range k.IDs {
		if id != k.ID {
			described[0].Aliases = append(described[0].Aliases, id)
		}
	}
	if err := d.Grype.Enrich(described); err != nil {
		return nil, err
	}
	k.Described = described[0]
	return k, nil
}

// Saved matches every saved inventory against the newest data without
// recording the findings history, for vsec explain without a target. Each is
// named by what it was saved as (SavedNames). An inventory that cannot be
// read is a failure of the outcome; the others are still matched.
func Saved(ctx context.Context, env *Env, d *Data) (*Outcome, error) {
	invs, err := env.Store.Inventories(ctx)
	if err != nil {
		return nil, err
	}
	out := &Outcome{Title: "every saved inventory", Unit: "inventories", Policy: env.Config.Policy(), Kinds: map[string]string{}}
	if invs, out.Failures, err = indexArchive(ctx, env, invs); err != nil {
		return nil, err
	}
	releases, err := env.Store.Releases(ctx)
	if err != nil {
		return nil, err
	}
	names := SavedNames(invs, releases)
	images := 0
	for _, inv := range invs {
		if inv.Kind == inventory.KindImage {
			images++
		}
	}
	out.Details = []string{fmt.Sprintf("%s: %s, %s", display.Plural(len(invs), "inventories"), display.Plural(images, "images"), display.Plural(len(invs)-images, "others")),
		display.Plural(len(releases), "releases")}
	task := env.Display.Task("matching", "Matching")
	task.Progress(0, len(invs), "inventories")
	var mu sync.Mutex
	done := 0
	err = parallel(ctx, len(invs), func(i int) error {
		name := names[invs[i].ID]
		res, kind, err := matchSavedOne(ctx, env, d, invs[i].ID, name)
		if err != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		mu.Lock()
		done++
		task.Progress(done, len(invs), "inventories")
		if err != nil {
			out.Failures = append(out.Failures, fmt.Sprintf("%s: %v", name, err))
		} else {
			out.Kinds[name] = kind
		}
		mu.Unlock()
		if err == nil {
			out.add(res, store.Change{})
		}
		return nil
	})
	if err != nil {
		task.Fail(err, fixOf(err))
		return nil, err
	}
	text, fields := matchText(out, d.Snapshot)
	task.Done(text, fields...)
	out.Matched = time.Now()
	return out, nil
}

// matchSavedOne matches one saved inventory under the name given, and
// returns its kind.
func matchSavedOne(ctx context.Context, env *Env, d *Data, id, name string) (matched, string, error) {
	m, err := env.Archive.Read(id)
	if err != nil {
		return matched{}, "", err
	}
	if m == nil {
		return matched{}, "", fmt.Errorf("inventory %s is in the index but not in the archive %s", id, tildePath(env.Archive.Dir()))
	}
	m.Location = name
	u, err := unitFromManifest(m)
	if err != nil {
		return matched{}, "", err
	}
	res, err := d.match(ctx, u)
	return res, m.Kind, err
}

// SavedNames names each saved inventory as people know it: an image by its
// first reference, with its short digest when another image has the same
// one, as a moved tag does; a commit's lockfiles as product@commit; and with
// the releases that hold it, such as "shop@v1.4.2".
func SavedNames(invs []store.Inventory, releases []store.Release) map[string]string {
	in := map[string][]string{}
	for _, r := range releases {
		for _, id := range r.Inventories {
			in[id] = append(in[id], r.Product+"@"+r.Release)
		}
	}
	base := map[string]string{}
	count := map[string]int{}
	for _, inv := range invs {
		name := inv.ID
		switch {
		case len(inv.Refs) > 0:
			name = inv.Refs[0]
		case inv.Product != "" && inv.Commit != "":
			name = inv.Product + "@" + shortCommit(inv.Commit)
		}
		base[inv.ID] = name
		count[name]++
	}
	out := map[string]string{}
	for _, inv := range invs {
		name := base[inv.ID]
		if count[name] > 1 && inv.Digest != "" {
			name += " (" + shortDigest(inv.Digest) + ")"
		}
		if rs := in[inv.ID]; len(rs) > 0 {
			slices.Sort(rs)
			name += " in " + strings.Join(slices.Compact(rs), ", ")
		}
		out[inv.ID] = name
	}
	return out
}

func shortCommit(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}
