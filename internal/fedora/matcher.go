package fedora

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/store"
)

// Matcher matches installed RPMs against the Fedora advisory store. It loads a
// release's builds once and reuses them for every image of a scan.
type Matcher struct {
	db      *sql.DB
	store   *store.Store
	mu      sync.Mutex
	index   map[int]map[string][]fix
	unfixed unfixedData // what Unfixed reads once
	now     func() time.Time
}

// fix is one vulnerability id that one build fixes.
type fix struct {
	Alias       string
	Severity    string
	Pushed      time.Time
	NVR         string
	EVR         EVR
	ID          string // CVE id, or the update alias when the update names none
	WholeUpdate bool   // attributed to the whole update, not tied to this build
	// EpochUnknown is set when Bodhi gives the build epoch 0 while other builds
	// of its package have an epoch: Bodhi gives 0 for some builds of such
	// packages (cups-2.4.20-1.fc46 of epoch 1, bind-9.18.51-12.fc46 of 32).
	EpochUnknown bool
}

// Match is a finding with how its id was attributed.
type Match struct {
	findings.Finding
	// WholeUpdate is set when the id belongs to a multi-build update and could not
	// be tied to this package's build.
	WholeUpdate bool
}

// MatchResult is everything the store says about one set of packages.
type MatchResult struct {
	// Missing are fixes the installed builds do not contain: the findings.
	Missing []Match
	// FixedInInstalled are ids the installed builds already fix. They are the
	// evidence for a customer scanner that compares upstream version numbers and
	// misses a backport.
	FixedInInstalled []Match
}

// NewMatcher returns a matcher reading the Fedora data of st.
func NewMatcher(st *store.Store) *Matcher {
	return &Matcher{db: st.DataDB(), store: st, index: map[int]map[string][]fix{}, now: time.Now}
}

// HasData reports whether a first sync of release completed.
func (m *Matcher) HasData(ctx context.Context, release int) (bool, error) {
	var through string
	err := m.db.QueryRowContext(ctx, `SELECT synced_through FROM fedora_sync WHERE release = ?`, release).Scan(&through)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read Fedora %d sync state: %w", release, err)
	}
	return through != "", nil
}

// Match returns a finding for every vulnerability id that a newer build of an
// installed RPM's source package fixes.
func (m *Matcher) Match(ctx context.Context, release int, pkgs []inventory.Package, location string) ([]findings.Finding, error) {
	res, err := m.MatchDetailed(ctx, release, pkgs, location)
	if err != nil {
		return nil, err
	}
	out := make([]findings.Finding, 0, len(res.Missing))
	for _, f := range res.Missing {
		out = append(out, f.Finding)
	}
	return out, nil
}

// MatchDetailed is Match with the attribution of each finding and the ids the
// installed builds already fix.
func (m *Matcher) MatchDetailed(ctx context.Context, release int, pkgs []inventory.Package, location string) (MatchResult, error) {
	index, err := m.load(ctx, release)
	if err != nil {
		return MatchResult{}, err
	}
	var res MatchResult
	for _, g := range bySource(pkgs) {
		name, src, err := ParseSourceRPM(g.srpm)
		if err != nil {
			slog.Debug("skip RPMs with unreadable source package", "source", g.srpm, "error", err)
			continue
		}
		fixes := index[name]
		if len(fixes) == 0 {
			continue
		}
		installed := src
		installed.Epoch = sourceEpoch(g.pkgs, src, fixes)
		for _, f := range earliestFixes(withEpoch(fixes, installed.Epoch)) {
			missing := CompareEVR(installed, f.EVR) < 0
			for _, p := range g.pkgs {
				finding := Match{Finding: m.finding(p, name, location, f), WholeUpdate: f.WholeUpdate}
				if missing {
					res.Missing = append(res.Missing, finding)
				} else {
					res.FixedInInstalled = append(res.FixedInInstalled, finding)
				}
			}
		}
	}
	sortMatches(res.Missing)
	sortMatches(res.FixedInInstalled)
	return res, nil
}

// sourceGroup is the binary RPMs of an inventory built from one source RPM.
type sourceGroup struct {
	srpm string
	pkgs []inventory.Package
}

// bySource groups the RPMs of pkgs by their source RPM, in the order they come.
func bySource(pkgs []inventory.Package) []sourceGroup {
	var groups []sourceGroup
	at := map[string]int{}
	for _, p := range pkgs {
		if p.Ecosystem != inventory.RPM || p.SourceRPM == "" {
			continue
		}
		i, ok := at[p.SourceRPM]
		if !ok {
			i = len(groups)
			at[p.SourceRPM] = i
			groups = append(groups, sourceGroup{srpm: p.SourceRPM})
		}
		groups[i].pkgs = append(groups[i].pkgs, p)
	}
	return groups
}

// sourceEpoch returns the epoch of the source package that pkgs were built from.
// Source RPM file names carry none, and a subpackage can have an epoch of its own
// (perl-IO has none while perl has 4, nodejs22-npm has 2 while nodejs22 has 1).
// So it is the epoch of a binary with the source's version, else the epoch of
// Bodhi's build of that version, else the highest epoch Bodhi gives the source
// package.
func sourceEpoch(pkgs []inventory.Package, src EVR, fixes []fix) int {
	found, epoch := false, 0
	for _, p := range pkgs {
		if p.Version != src.Version+"-"+src.Release {
			continue
		}
		found = true
		if p.Epoch != nil {
			epoch = max(epoch, *p.Epoch)
		}
	}
	if found {
		return epoch
	}
	for _, f := range fixes {
		if f.EpochUnknown {
			continue
		}
		if f.EVR.Version == src.Version && f.EVR.Release == src.Release {
			return f.EVR.Epoch
		}
		epoch = max(epoch, f.EVR.Epoch)
	}
	return epoch
}

// withEpoch returns fixes with every unknown epoch set to epoch, the installed
// one, so those builds compare by version and release alone, as Grype's
// MissingEpochStrategyAuto compares a version without an epoch.
func withEpoch(fixes []fix, epoch int) []fix {
	out := make([]fix, len(fixes))
	for i, f := range fixes {
		if f.EpochUnknown {
			f.EVR.Epoch = epoch
		}
		out[i] = f
	}
	return out
}

func (m *Matcher) finding(p inventory.Package, source, location string, f fix) findings.Finding {
	version := p.Version
	if p.Epoch != nil && *p.Epoch > 0 {
		version = fmt.Sprintf("%d:%s", *p.Epoch, p.Version)
	}
	sev, from := findings.ParseSeverity(f.Severity), ""
	if sev != findings.Unknown {
		from = "Fedora" // Bodhi's rating of the update
	}
	return findings.Finding{
		Location:      location,
		Ecosystem:     inventory.RPM,
		Package:       p.Name,
		Version:       version,
		SourcePackage: source,
		ID:            f.ID,
		Severity:      sev,
		SeverityFrom:  from,
		FixedIn:       f.EVR.String(),
		FixState:      findings.FixAvailable,
		FixDate:       f.Pushed,
		Advisory:      f.Alias,
		Matchers:      []string{findings.MatcherFedora},
		Data:          findings.DataFedora,
		Shipped:       true,
		Paths:         append([]string(nil), p.Paths...),
	}
}

// earliestFixes keeps, per vulnerability id, the lowest build that fixes it: an
// installed build at or above it has the fix. When that update gives no severity,
// the highest severity another update gives the same id is used.
func earliestFixes(fixes []fix) []fix {
	best := map[string]fix{}
	severity := map[string]findings.Severity{}
	var ids []string
	for _, f := range fixes {
		if s := findings.ParseSeverity(f.Severity); s > severity[f.ID] {
			severity[f.ID] = s
		}
		cur, ok := best[f.ID]
		if !ok {
			ids = append(ids, f.ID)
		}
		if !ok || better(f, cur) {
			best[f.ID] = f
		}
	}
	sort.Strings(ids)
	out := make([]fix, 0, len(ids))
	for _, id := range ids {
		f := best[id]
		if findings.ParseSeverity(f.Severity) == findings.Unknown && severity[id] != findings.Unknown {
			f.Severity = severity[id].String()
		}
		out = append(out, f)
	}
	return out
}

// better orders fixes of one id: lower build first, then a build-tied attribution,
// then the earlier push.
func better(a, b fix) bool {
	if c := CompareEVR(a.EVR, b.EVR); c != 0 {
		return c < 0
	}
	if a.WholeUpdate != b.WholeUpdate {
		return !a.WholeUpdate
	}
	if !a.Pushed.Equal(b.Pushed) {
		return a.Pushed.Before(b.Pushed)
	}
	return a.Alias < b.Alias
}

func sortMatches(ms []Match) {
	sort.SliceStable(ms, func(i, j int) bool {
		a, b := ms[i], ms[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.ID < b.ID
	})
}

// load reads every build of release with the ids it fixes, keyed by source package.
func (m *Matcher) load(ctx context.Context, release int) (map[string][]fix, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if idx, ok := m.index[release]; ok {
		return idx, nil
	}
	rows, err := m.db.QueryContext(ctx, `
		SELECT u.alias, u.severity, u.date_pushed, b.nvr, b.name, b.epoch, b.version, b.rel, c.build, c.cve,
			b.epoch = 0 AND b.name IN (SELECT name FROM fedora_builds WHERE epoch > 0)
		FROM fedora_updates u
		JOIN fedora_builds b ON b.alias = u.alias
		LEFT JOIN fedora_cves c ON c.alias = u.alias AND (c.build = b.nvr OR c.build = '')
		WHERE u.release = ?`, release)
	if err != nil {
		return nil, fmt.Errorf("read Fedora %d builds: %w", release, err)
	}
	defer closeRows(ctx, rows)
	idx := map[string][]fix{}
	var noID []unattributed
	hasID := map[string]bool{}
	for rows.Next() {
		var f fix
		var name, pushed string
		var attributed, cve sql.NullString
		if err := rows.Scan(&f.Alias, &f.Severity, &pushed, &f.NVR, &name, &f.EVR.Epoch, &f.EVR.Version, &f.EVR.Release, &attributed, &cve, &f.EpochUnknown); err != nil {
			return nil, fmt.Errorf("scan Fedora %d build: %w", release, err)
		}
		f.Pushed = parseStored(pushed)
		if !cve.Valid {
			noID = append(noID, unattributed{name: name, fix: f})
			continue
		}
		hasID[f.Alias] = true
		f.ID = cve.String
		f.WholeUpdate = attributed.String == ""
		idx[name] = append(idx[name], f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Fedora %d builds: %w", release, err)
	}
	// An update that names no CVE at all is reported by its own id. A build of an
	// update whose CVEs all belong to other builds fixes nothing known.
	for _, u := range noID {
		if !hasID[u.fix.Alias] {
			u.fix.ID = u.fix.Alias
			idx[u.name] = append(idx[u.name], u.fix)
		}
	}
	m.index[release] = idx
	return idx, nil
}

// unattributed is a build that the join found no attributed id for.
type unattributed struct {
	name string
	fix  fix
}
