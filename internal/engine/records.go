package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	syftpkg "github.com/anchore/syft/syft/pkg"

	"github.com/jsnjack/vsec/internal/findings"
)

// Records returns the records of the Grype database that name a package of
// the SBOM at any version, with whether the installed version is affected.
// Each package goes to the matchers Grype gives it, as a scan matches it, but
// they read the database through a provider that keeps every record it
// returns: Grype's matchers fetch all records of a package and filter them by
// version themselves. A record is affected when the matcher matched it, so
// the answer is Grype's own. keep chooses the records by their ids; nil keeps
// every record.
func (d *DB) Records(ctx context.Context, sbomData []byte, location string, keep func(ids []string) bool) ([]findings.Record, error) {
	pkgs, _, err := readPackages(sbomData)
	if err != nil {
		return nil, err
	}
	index, stock := matcherIndex(matchers())
	var out []findings.Record
	for _, p := range pkgs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		chosen := index[p.Type]
		if len(chosen) == 0 {
			chosen = []match.Matcher{stock}
		}
		for _, m := range chosen {
			rec := &recordingProvider{Provider: d.provider}
			matched, err := callMatcher(m, rec, p)
			if err != nil {
				return nil, fmt.Errorf("find the records of %s %s: %w", p.Name, p.Version, err)
			}
			out = append(out, d.records(p, location, rec.found(), matched, keep)...)
		}
	}
	return out, nil
}

// matcherIndex sorts matchers by the package types they match, as Grype's
// VulnerabilityMatcher does; the stock matcher takes every other type.
func matcherIndex(ms []match.Matcher) (map[syftpkg.Type][]match.Matcher, match.Matcher) {
	index := map[syftpkg.Type][]match.Matcher{}
	var stock match.Matcher
	for _, m := range ms {
		if m.Type() == match.StockMatcher {
			stock = m
			continue
		}
		for _, t := range m.PackageTypes() {
			index[t] = append(index[t], m)
		}
	}
	return index, stock
}

// callMatcher runs one matcher on one package, and turns a panic into an
// error, as Grype does.
func callMatcher(m match.Matcher, vp vulnerability.Provider, p pkg.Package) (matches []match.Match, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("the %s matcher panicked: %v", m.Type(), e)
		}
	}()
	matches, _, err = m.Match(vp, p)
	return matches, err
}

// recordingProvider keeps every record the database returns to a matcher.
type recordingProvider struct {
	vulnerability.Provider
	mu   sync.Mutex
	seen []vulnerability.Vulnerability
}

// FindVulnerabilities implements vulnerability.Provider.
func (r *recordingProvider) FindVulnerabilities(criteria ...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	vs, err := r.Provider.FindVulnerabilities(criteria...)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, vs...)
	return vs, err
}

func (r *recordingProvider) found() []vulnerability.Vulnerability {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen
}

// records turns the records a matcher read for p into findings.Records, once
// each: a matcher reads some records twice, by the package's own name and by
// its source package's.
func (d *DB) records(p pkg.Package, location string, seen []vulnerability.Vulnerability, matched []match.Match, keep func([]string) bool) []findings.Record {
	affected := map[string]bool{}
	for _, m := range matched {
		affected[recordKey(m.Vulnerability)] = true
	}
	done := map[string]bool{}
	var out []findings.Record
	for _, v := range seen {
		k := recordKey(v)
		if done[k] {
			continue
		}
		done[k] = true
		if keep != nil && !keep(recordIDs(v)) {
			continue
		}
		r := findings.Record{Finding: d.finding(match.Match{Vulnerability: v, Package: p}, location), Source: sourceOf(v.Namespace), Range: rangeOf(v)}
		switch {
		case v.Unaffected:
			r.Note = r.Source + " lists this version as not affected"
		default:
			r.Affected = affected[k]
		}
		out = append(out, r)
	}
	return out
}

func recordKey(v vulnerability.Vulnerability) string {
	return v.ID + "\x00" + v.Namespace + "\x00" + v.PackageName + "\x00" + rangeOf(v) + "\x00" + fmt.Sprint(v.Unaffected)
}

func recordIDs(v vulnerability.Vulnerability) []string {
	ids := []string{v.ID}
	for _, r := range v.RelatedVulnerabilities {
		ids = append(ids, r.ID)
	}
	return ids
}

// rangeOf writes the versions a record says are affected, without the
// version format Grype adds: "< 0:8.18.0-16.fc44".
func rangeOf(v vulnerability.Vulnerability) string {
	if v.Constraint == nil {
		return ""
	}
	s := strings.TrimSpace(v.Constraint.String())
	if i := strings.LastIndex(s, " ("); i > 0 && strings.HasSuffix(s, ")") {
		s = s[:i]
	}
	if s == "none" {
		return ""
	}
	return s
}

// sourceOf names the data a Grype record comes from: its provider, with the
// release for a distribution's record, such as "Debian 12" for the
// namespace debian:distro:debian:12.
func sourceOf(namespace string) string {
	name := raterOf(namespace)
	parts := strings.Split(namespace, ":")
	if len(parts) == 4 && parts[1] == "distro" && parts[3] != "" {
		return name + " " + parts[3]
	}
	return name
}
