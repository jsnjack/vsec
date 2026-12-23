package scan

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/releases"
)

// stableFixes replaces a pre-release that an advisory names as the fix by the
// lowest stable version with the fix, from the versions vsec update stored:
// 3.0.0-alpha.0 becomes 3.0.0. A finding keeps the pre-release when the
// installed version is one itself, when no stable version has the fix yet,
// and when vsec has no versions of the package.
func (d *Data) stableFixes(ctx context.Context, list []findings.Finding) error {
	for i := range list {
		f := &list[i]
		if f.FixState != findings.FixAvailable || !slices.Contains(releases.Ecosystems, f.Ecosystem) || releases.IsPreRelease(f.Ecosystem, f.Version) {
			continue
		}
		var stable, pre []string
		ahead := false // a stable fix is an upgrade from the installed version
		for _, v := range strings.Split(f.FixedIn, ", ") {
			if releases.IsPreRelease(f.Ecosystem, v) {
				pre = append(pre, v)
				continue
			}
			stable = append(stable, v)
			order, ok := releases.Compare(f.Ecosystem, v, f.Version)
			ahead = ahead || !ok || order > 0
		}
		if len(pre) == 0 {
			continue
		}
		if !ahead {
			v, err := d.lowestStable(ctx, *f, pre)
			if err != nil {
				return err
			}
			if v == "" {
				continue
			}
			// The advisory's date is that of the pre-release.
			stable, f.FixDate = append(stable, v), time.Time{}
		}
		f.FixedIn = strings.Join(stable, ", ")
	}
	return nil
}

// lowestStable returns the lowest stable version at or above the lowest of
// the pre-releases that f's vulnerability does not affect, or "". Grype
// decides whether it does: an advisory can have a second range above the
// pre-release.
func (d *Data) lowestStable(ctx context.Context, f findings.Finding, pre []string) (string, error) {
	versions, err := releases.Stable(ctx, d.store.DataDB(), f.Ecosystem, f.Package)
	if err != nil || len(versions) == 0 {
		return "", err
	}
	first := ""
	for _, v := range pre {
		if order, ok := releases.Compare(f.Ecosystem, v, f.Version); !ok || order < 0 {
			continue
		}
		if order, ok := releases.Compare(f.Ecosystem, v, first); first == "" || (ok && order < 0) {
			first = v
		}
	}
	if first == "" {
		return "", nil
	}
	versions = releases.From(f.Ecosystem, versions, first)
	return inBatches(versions, func(batch []string) (string, error) { return d.firstUnaffected(ctx, f, batch) })
}

// inBatches gives find the versions a few at a time, twice as many after each
// batch, until it returns one. The lowest version is nearly always the one,
// and matching all of a package with many advisories, such as Django, took up
// to 20 seconds.
func inBatches(versions []string, find func([]string) (string, error)) (string, error) {
	for size := 1; len(versions) > 0; size *= 2 {
		batch := versions[:min(size, len(versions))]
		v, err := find(batch)
		if v != "" || err != nil {
			return v, err
		}
		versions = versions[len(batch):]
	}
	return "", nil
}

// firstUnaffected returns the first of the versions of f's package that f's
// vulnerability does not affect, or "".
func (d *Data) firstUnaffected(ctx context.Context, f findings.Finding, versions []string) (string, error) {
	pkgs := make([]inventory.Package, len(versions))
	for i, v := range versions {
		pkgs[i] = inventory.Package{Ecosystem: f.Ecosystem, Name: f.Package, Version: v}
	}
	hits, _, err := d.Grype.MatchPackages(ctx, pkgs, f.Location, nil)
	if err != nil {
		return "", err
	}
	ids := findings.Identifiers(f)
	affected := map[string]bool{}
	for _, h := range hits {
		if slices.ContainsFunc(findings.Identifiers(h), func(id string) bool { return slices.Contains(ids, id) }) {
			affected[h.Version] = true
		}
	}
	for _, v := range versions {
		if !affected[v] {
			return v, nil
		}
	}
	return "", nil
}
