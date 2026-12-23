package fedora

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Upstream is what Unfixed reads from Grype's database (engine.DB).
type Upstream interface {
	// CPERecords returns NVD's records of ids that name an application's
	// CPE, one per range, keyed by id; Package is "vendor product".
	CPERecords(ids []string) (map[string][]findings.Record, error)
	// RedHatRecords returns Red Hat's records of the source packages names,
	// keyed by name.
	RedHatRecords(names []string) (map[string][]findings.Record, error)
	// Published returns when NVD published ids, keyed by id.
	Published(ids []string) (map[string]time.Time, error)
}

// UnfixedResult is what Unfixed concludes for one set of RPMs.
type UnfixedResult struct {
	// Findings are the vulnerabilities no Fedora update for the release
	// fixes yet, open, one per binary RPM of the source package.
	Findings []findings.Finding
	// Records say for vsec explain why each vulnerability someone names for
	// a source package is open, outside NVD's range, or undecided.
	Records []findings.Record
}

// otherFix is a build that Fedora's data says fixes a vulnerability.
type otherFix struct {
	Release int
	Alias   string
	Pushed  time.Time
	NVR     string
	EVR     EVR
}

// trackerRef is an open tracker bug of a component.
type trackerRef struct {
	Bug   int
	Scope string // "all" or a release number
}

// unfixedData is what Unfixed reads once and keeps for every image.
type unfixedData struct {
	loaded   bool
	fixes    map[string]map[string][]otherFix   // source package → id → the builds of each release that fix it
	trackers map[string]map[string][]trackerRef // component → id → its open trackers
	redHat   map[string][]findings.Record       // source package → Red Hat's records
	cpes     map[string][]findings.Record       // id → NVD's application CPE records
	cpeRead  map[string]bool
	products map[string]map[string]bool // source package → the NVD products, "vendor product", its version is compared with
	recorded map[string]bool            // components written to fedora_components by this process
	// history is when the Fedora updates in the store begin: a fix pushed
	// before it is in none of them.
	history   time.Time
	published map[string]time.Time // id → when NVD published it, for ids read
	// testing are the updates on their way to stable: release → source
	// package → id → the builds that fix it. testingRead are the releases
	// whose updates in testing were read.
	testing     map[int]map[string]map[string][]testingFix
	testingRead map[int]bool
	paces       map[string]pace // source package → how long its updates are in testing
}

// Unfixed returns the vulnerabilities of the installed RPMs that no Fedora
// update for release fixes yet. Fedora's data names fixes only, so such a
// vulnerability shows nowhere in it. It takes the CVEs that someone ties to
// an RPM's source package: Fedora's update of another release, an update of
// this release still in testing, an open Fedora tracker bug in Bugzilla
// (TrackerSource) or Red Hat's data for the same source package. An update in
// testing with a newer build of the package decides, as it will once it is
// stable; when it names the CVE for none of its packages, only where NVD
// gives no range. Of the others it keeps those whose upstream version is in NVD's
// affected range, for the products that Fedora's own fixes of the package
// name, so that a CVE filed on the wrong component (node-tar's on GNU tar)
// or a product that bundles the package (Java's libxslt) does not count.
// Then Fedora decides: an id its data names for the release is left to
// Match, and a fix of another release in the same or an older build, or a
// changelog of the installed build that names the id, counts as fixed.
// An id only Red Hat's data names that NVD published before the stored
// Fedora updates begin is undecided: a release vsec does not read may have
// fixed it, as Fedora 39 fixed avahi's CVEs of 2023, which NVD's range of
// avahi before 0.9 still gives Fedora's 0.9~rc2.
//
// Each finding says when to expect its fix: the date an update in testing is
// likely to reach stable, or how long the release usually takes.
//
// On 24 Fedora 44 images it found 97 CVEs in 20 source packages, among them
// 14 of openssl 3.5.9, which OpenSSL fixed in 3.5.10 and Fedora 44 had not
// shipped; Grype's CLI and Trivy report none of them.
func (m *Matcher) Unfixed(ctx context.Context, release int, pkgs []inventory.Package, location string, changelogs map[string][]string, up Upstream) (UnfixedResult, error) {
	index, err := m.load(ctx, release)
	if err != nil {
		return UnfixedResult{}, err
	}
	type group struct {
		name      string
		installed EVR
		pkgs      []inventory.Package
	}
	var groups []group
	var names []string
	for _, g := range bySource(pkgs) {
		name, src, err := ParseSourceRPM(g.srpm)
		if err != nil {
			continue
		}
		installed := src
		installed.Epoch = sourceEpoch(g.pkgs, src, index[name])
		groups = append(groups, group{name: name, installed: installed, pkgs: g.pkgs})
		names = append(names, name)
	}
	if len(groups) == 0 {
		return UnfixedResult{}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d := &m.unfixed
	if err := m.loadUnfixed(ctx); err != nil {
		return UnfixedResult{}, err
	}
	if err := m.recordComponents(ctx, names); err != nil {
		return UnfixedResult{}, err
	}
	if err := d.readRedHat(up, names); err != nil {
		return UnfixedResult{}, err
	}
	var need []string
	for _, g := range groups {
		need = append(need, d.attributed(g.name)...)
		need = append(need, d.candidates(g.name, release)...)
	}
	if err := d.readCPEs(up, need); err != nil {
		return UnfixedResult{}, err
	}
	var dated []string // the ids whose publication matters
	for _, g := range groups {
		ids := d.candidates(g.name, release)
		for _, id := range ids {
			if d.redHatOnly(g.name, id, release) {
				dated = append(dated, id)
			}
		}
		if len(ids) > 0 && d.testingRead[release] {
			dated = append(dated, d.releaseFixes(g.name, release)...)
		}
	}
	if err := d.readPublished(up, dated); err != nil {
		return UnfixedResult{}, err
	}
	now := m.now()
	var res UnfixedResult
	for _, g := range groups {
		named := map[string]bool{}
		for _, f := range index[g.name] {
			named[f.ID] = true
		}
		logged := changelogIDs(changelogs, g.pkgs)
		products := d.productsOf(g.name)
		version := upstreamVersion(g.installed)
		first := slices.MinFunc(g.pkgs, func(a, b inventory.Package) int { return strings.Compare(a.Name, b.Name) })
		noUpdate := fmt.Sprintf("No Fedora %d update fixes it yet", release)
		wait := ""
		if d.testingRead[release] {
			wait = waitOutlook(g.name, release, d.lagOf(g.name, release))
		}
		for _, id := range d.candidates(g.name, release) {
			if named[id] || logged[id] || fixedInBuild(d.fixes[g.name][id], release, g.installed) {
				continue
			}
			others := d.evidence(g.name, id, release)
			evidence := others
			source := UpdatesSource(release)
			tested, testing := d.inTesting(g.name, id, release, g.installed)
			if testing && CompareEVR(g.installed, tested.EVR) >= 0 {
				if tested.Tied || !d.namedElsewhere(g.name, id, release) {
					res.Records = append(res.Records, findings.Record{Finding: unfixedFinding(first, g.name, location, id, ""), Source: source, Range: "< " + tested.EVR.String(),
						Note: "The installed build has the fix, from an update that is still in testing (" + tested.Alias + ")."})
					continue
				}
				testing = false // the update names it for another of its packages
			}
			outlook := findings.Finding{FixOutlook: wait}
			if testing {
				p, err := d.paceOf(ctx, m.db, g.name)
				if err != nil {
					return UnfixedResult{}, err
				}
				outlook.FixOutlook, outlook.FixExpected = testingOutlook(g.name, tested, p, now)
				outlook.FixInTesting = tested.NVR
				evidence = joinNotes(tested.Alias+", in testing, fixes it in "+tested.NVR, others)
			}
			unfixed := func(p inventory.Package, evidence string) findings.Finding {
				f := unfixedFinding(p, g.name, location, id, evidence)
				f.FixInTesting, f.FixExpected, f.FixOutlook = outlook.FixInTesting, outlook.FixExpected, outlook.FixOutlook
				return f
			}
			var ranges []findings.Record
			for _, r := range d.cpes[id] {
				if products[r.Package] && r.Range != "" {
					ranges = append(ranges, r)
				}
			}
			hit, decided := affectedRange(version, ranges)
			before := d.beforeHistory(g.name, id, release)
			switch {
			case testing && (tested.Tied || !decided):
				// Fedora says the installed build lacks the fix, whatever NVD's
				// range says, as Match will once the update is stable. NVD's
				// range decides only a CVE that an update of several packages
				// names for none of them.
				fixed, rng := "", "< "+tested.EVR.String()
				listed := ""
				if hit != nil {
					listed = nvdLists(hit.Range)
					if hit.FixState == findings.FixAvailable {
						fixed = hit.FixedIn
					}
				}
				for _, p := range g.pkgs {
					f := unfixed(p, evidence)
					f.FixedUpstream = fixed
					if s := findings.ParseSeverity(tested.Severity); s != findings.Unknown {
						f.Severity, f.SeverityFrom = s, "Fedora" // as Match rates a stable update's
					}
					res.Findings = append(res.Findings, f)
					res.Records = append(res.Records, findings.Record{Finding: f, Source: source, Range: rng, Affected: true, Note: sentences(fmt.Sprintf("The fix is not in Fedora %d stable yet", release), listed, others)})
				}
			case decided && hit != nil && before != "":
				r := findings.Record{Finding: unfixed(first, ""), Source: source, Range: hit.Range, Undecided: true,
					Note: sentences(nvdLists(hit.Range), noUpdate, evidence, before)}
				res.Records = append(res.Records, r)
			case !decided:
				r := findings.Record{Finding: unfixed(first, ""), Source: source, Undecided: true,
					Note: sentences(noRange(products), noUpdate, evidence)}
				res.Records = append(res.Records, r)
			case hit == nil:
				ranges := joinRanges(ranges)
				r := findings.Record{Finding: unfixedFinding(first, g.name, location, id, ""), Source: source, Range: ranges,
					Note: sentences("NVD lists only versions "+ranges+" as affected, so the installed "+version+" is not", evidence)}
				res.Records = append(res.Records, r)
			default:
				fixed := ""
				if hit.FixState == findings.FixAvailable {
					fixed = hit.FixedIn
				}
				note := sentences(noUpdate, nvdLists(hit.Range), evidence)
				for _, p := range g.pkgs {
					f := unfixed(p, evidence)
					f.FixedUpstream = fixed
					res.Findings = append(res.Findings, f)
					res.Records = append(res.Records, findings.Record{Finding: f, Source: source, Range: hit.Range, Affected: true, Note: note})
				}
			}
		}
	}
	return res, nil
}

// unfixedFinding is an open vulnerability of RPM p that no Fedora update
// fixes yet. Its severity comes from engine.Enrich, after the merge.
func unfixedFinding(p inventory.Package, source, location, id, evidence string) findings.Finding {
	version := p.Version
	if p.Epoch != nil && *p.Epoch > 0 {
		version = fmt.Sprintf("%d:%s", *p.Epoch, p.Version)
	}
	return findings.Finding{
		Location:      location,
		Ecosystem:     inventory.RPM,
		Package:       p.Name,
		Version:       version,
		SourcePackage: source,
		ID:            id,
		FixState:      findings.FixNone,
		NoDistroFix:   evidence,
		Matchers:      []string{findings.MatcherFedora},
		Data:          findings.DataFedora,
		Shipped:       true,
		Paths:         append([]string(nil), p.Paths...),
	}
}

// loadUnfixed reads, once, the builds of every release that Fedora's data
// ties a CVE to, and the stored tracker bugs. An update's id not tied to one
// of its builds says nothing about which package it belongs to.
func (m *Matcher) loadUnfixed(ctx context.Context) error {
	d := &m.unfixed
	if d.loaded {
		return nil
	}
	d.fixes = map[string]map[string][]otherFix{}
	rows, err := m.db.QueryContext(ctx, `
		SELECT b.name, u.release, u.alias, u.date_pushed, b.nvr, b.epoch, b.version, b.rel, c.cve
		FROM fedora_cves c
		JOIN fedora_builds b ON b.alias = c.alias AND b.nvr = c.build
		JOIN fedora_updates u ON u.alias = c.alias
		WHERE c.cve LIKE 'CVE-%'`)
	if err != nil {
		return fmt.Errorf("read the CVEs of Fedora's builds: %w", err)
	}
	defer closeRows(ctx, rows)
	for rows.Next() {
		var name, id, pushed string
		var f otherFix
		if err := rows.Scan(&name, &f.Release, &f.Alias, &pushed, &f.NVR, &f.EVR.Epoch, &f.EVR.Version, &f.EVR.Release, &id); err != nil {
			return fmt.Errorf("read the CVEs of Fedora's builds: %w", err)
		}
		f.Pushed = parseStored(pushed)
		if d.fixes[name] == nil {
			d.fixes[name] = map[string][]otherFix{}
		}
		d.fixes[name][id] = append(d.fixes[name][id], f)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read the CVEs of Fedora's builds: %w", err)
	}
	d.trackers = map[string]map[string][]trackerRef{}
	trows, err := m.db.QueryContext(ctx, `SELECT component, cve, bug, scope FROM fedora_trackers ORDER BY bug`)
	if err != nil {
		return fmt.Errorf("read Fedora's tracker bugs: %w", err)
	}
	defer closeRows(ctx, trows)
	for trows.Next() {
		var component, id string
		var t trackerRef
		if err := trows.Scan(&component, &id, &t.Bug, &t.Scope); err != nil {
			return fmt.Errorf("read Fedora's tracker bugs: %w", err)
		}
		if d.trackers[component] == nil {
			d.trackers[component] = map[string][]trackerRef{}
		}
		d.trackers[component][id] = append(d.trackers[component][id], t)
	}
	if err := trows.Err(); err != nil {
		return fmt.Errorf("read Fedora's tracker bugs: %w", err)
	}
	d.redHat, d.cpes, d.cpeRead = map[string][]findings.Record{}, map[string][]findings.Record{}, map[string]bool{}
	d.products, d.recorded, d.published = map[string]map[string]bool{}, map[string]bool{}, map[string]time.Time{}
	var first sql.NullString
	if err := m.db.QueryRowContext(ctx, `SELECT MIN(date_pushed) FROM fedora_updates WHERE date_pushed <> ''`).Scan(&first); err != nil {
		return fmt.Errorf("read when the Fedora updates begin: %w", err)
	}
	d.history = parseStored(first.String)
	if err := d.loadTesting(ctx, m.db); err != nil {
		return err
	}
	d.loaded = true
	return nil
}

// recordComponents notes the source packages a scan met, so that the next
// vsec update reads their tracker bugs.
func (m *Matcher) recordComponents(ctx context.Context, names []string) error {
	var fresh []string
	for _, n := range names {
		if !m.unfixed.recorded[n] {
			fresh = append(fresh, n)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("record Fedora components: %w", err)
	}
	day := time.Now().UTC().Format(time.DateOnly)
	for _, n := range fresh {
		if _, err := tx.ExecContext(ctx, `INSERT INTO fedora_components(name, seen) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET seen = excluded.seen`, n, day); err != nil {
			if rbErr := tx.Rollback(); rbErr != nil {
				slog.Debug("roll back Fedora components", "error", rbErr)
			}
			return fmt.Errorf("record Fedora component %s: %w", n, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("record Fedora components: %w", err)
	}
	for _, n := range fresh {
		m.unfixed.recorded[n] = true
	}
	return nil
}

// readRedHat reads Red Hat's records of the names not read yet.
func (d *unfixedData) readRedHat(up Upstream, names []string) error {
	var fresh []string
	for _, n := range names {
		if _, ok := d.redHat[n]; !ok {
			fresh = append(fresh, n)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	got, err := up.RedHatRecords(fresh)
	if err != nil {
		return err
	}
	for _, n := range fresh {
		d.redHat[n] = got[n] // nil when Red Hat names none: read
	}
	return nil
}

// readCPEs reads NVD's records of the ids not read yet.
func (d *unfixedData) readCPEs(up Upstream, ids []string) error {
	var fresh []string
	for _, id := range ids {
		if !d.cpeRead[id] {
			d.cpeRead[id] = true
			fresh = append(fresh, id)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	got, err := up.CPERecords(fresh)
	if err != nil {
		return err
	}
	for id, rs := range got {
		d.cpes[id] = rs
	}
	return nil
}

// attributed returns the CVEs that Fedora's data ties to builds of name, in
// any release: the evidence for which NVD products name is.
func (d *unfixedData) attributed(name string) []string {
	return slices.Sorted(func(yield func(string) bool) {
		for id := range d.fixes[name] {
			if !yield(id) {
				return
			}
		}
	})
}

// candidates returns the CVEs someone ties to the source package name for
// release: Fedora's builds of other releases, its builds in testing, open
// tracker bugs that cover release, and Red Hat's records.
func (d *unfixedData) candidates(name string, release int) []string {
	set := map[string]bool{}
	for id, fs := range d.fixes[name] {
		if slices.ContainsFunc(fs, func(f otherFix) bool { return f.Release != release }) {
			set[id] = true
		}
	}
	for id := range d.testing[release][name] {
		set[id] = true
	}
	for id, ts := range d.trackers[name] {
		if slices.ContainsFunc(ts, func(t trackerRef) bool { return covers(t, release) }) {
			set[id] = true
		}
	}
	for _, r := range d.redHat[name] {
		if strings.HasPrefix(r.ID, "CVE-") {
			set[r.ID] = true
		}
	}
	return slices.Sorted(func(yield func(string) bool) {
		for id := range set {
			if !yield(id) {
				return
			}
		}
	})
}

// namedElsewhere reports whether anyone but an update in testing ties id to
// the source package name for release.
func (d *unfixedData) namedElsewhere(name, id string, release int) bool {
	_, redHat := newestRedHat(d.redHat[name], id)
	return redHat || slices.ContainsFunc(d.fixes[name][id], func(f otherFix) bool { return f.Release != release }) ||
		slices.ContainsFunc(d.trackers[name][id], func(t trackerRef) bool { return covers(t, release) })
}

// redHatOnly reports whether only Red Hat's data ties id to the source
// package name for release: no Fedora build of another release or in testing
// fixes it and no open tracker covers release.
func (d *unfixedData) redHatOnly(name, id string, release int) bool {
	if len(d.testing[release][name][id]) > 0 {
		return false
	}
	if slices.ContainsFunc(d.fixes[name][id], func(f otherFix) bool { return f.Release != release }) {
		return false
	}
	return !slices.ContainsFunc(d.trackers[name][id], func(t trackerRef) bool { return covers(t, release) })
}

// beforeHistory says why vsec cannot tell whether Fedora fixed id, when only
// Red Hat's data ties it to name and NVD published it before the stored
// Fedora updates begin, or "".
func (d *unfixedData) beforeHistory(name, id string, release int) string {
	p, ok := d.published[id]
	if !ok || d.history.IsZero() || !p.Before(d.history) || !d.redHatOnly(name, id, release) {
		return ""
	}
	return "NVD published it on " + p.UTC().Format(time.DateOnly) + ", but vsec has Fedora updates only from " +
		d.history.UTC().Format(time.DateOnly) + ", so an earlier fix would be missed"
}

// readPublished reads when NVD published the ids not read yet.
func (d *unfixedData) readPublished(up Upstream, ids []string) error {
	var fresh []string
	for _, id := range ids {
		if _, ok := d.published[id]; !ok && !slices.Contains(fresh, id) {
			fresh = append(fresh, id)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	got, err := up.Published(fresh)
	if err != nil {
		return err
	}
	for _, id := range fresh {
		d.published[id] = got[id] // zero when NVD does not know it: read
	}
	return nil
}

// covers reports whether a tracker covers release.
func covers(t trackerRef, release int) bool {
	return t.Scope == "all" || t.Scope == strconv.Itoa(release)
}

// productsOf returns the NVD products whose versions are name's: those
// named like it (libexpat for expat, node.js for nodejs22), or by
// productAliases, that NVD's records of the CVEs Fedora's own fixes of name
// name give, or else Red Hat's data. A product named otherwise numbers its
// versions otherwise: Red Hat files Go's CVEs on skopeo, and NVD gives
// them Go's versions, which compared with skopeo's made 45 false findings.
// Fedora's come first because Red Hat's data files some CVEs on the wrong
// component: node-tar's on GNU tar.
func (d *unfixedData) productsOf(name string) map[string]bool {
	if p, ok := d.products[name]; ok {
		return p
	}
	var redHat []string
	for _, r := range d.redHat[name] {
		redHat = append(redHat, r.ID)
	}
	slices.Sort(redHat)
	keep := map[string]bool{}
	for _, ids := range [][]string{d.attributed(name), slices.Compact(redHat)} {
		for p := range d.countProducts(ids) {
			if sameName(p, name) {
				keep[p] = true
			}
		}
		if len(keep) > 0 {
			break
		}
	}
	d.products[name] = keep
	return keep
}

// productAliases are NVD's names of the products some Fedora source
// packages build under another name, with the same version numbers.
var productAliases = map[string][]string{
	"libpq":           {"postgresql"},
	"xorg-x11-server": {"xorg-server", "x_server"},
}

// countProducts counts the CVEs of ids that NVD's records give each product.
func (d *unfixedData) countProducts(ids []string) map[string]int {
	counts := map[string]int{}
	for _, id := range ids {
		seen := map[string]bool{}
		for _, r := range d.cpes[id] {
			if !seen[r.Package] {
				seen[r.Package] = true
				counts[r.Package]++
			}
		}
	}
	return counts
}

// sameName reports whether the NVD product "vendor product" is named like
// the source package name: equal without punctuation or case, the same but
// for a lib prefix or the version a name such as nodejs22 or python3.14
// ends in, or one of its productAliases.
func sameName(product, name string) bool {
	_, p, _ := strings.Cut(product, " ")
	if slices.ContainsFunc(productAliases[name], func(a string) bool { return squash(a) == squash(p) }) {
		return true
	}
	p = squash(p)
	n := squash(name)
	for _, v := range []string{n, strings.TrimRight(n, "0123456789")} {
		if v != "" && (p == v || p == "lib"+v || "lib"+p == v) {
			return true
		}
	}
	return false
}

// squash keeps the letters and digits of s, in lower case.
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, s)
}

// postRelease matches the upstream post-release a Fedora release field
// starts with, as Fedora writes sudo 1.9.17p2: 1.9.17-10.p2.fc44.
var postRelease = regexp.MustCompile(`^\d+\.(p\d+)(?:\.|$)`)

// upstreamVersion is the version upstream gave the installed build, as NVD
// writes it.
func upstreamVersion(e EVR) string {
	if m := postRelease.FindStringSubmatch(undist(e.Release)); m != nil {
		return e.Version + m[1]
	}
	return e.Version
}

// fixedInBuild reports whether Fedora's update of another release fixes the
// vulnerability in a build of the installed version whose release is not
// above the installed one.
func fixedInBuild(fixes []otherFix, release int, installed EVR) bool {
	mine := EVR{Version: installed.Version, Release: undist(installed.Release)}
	return slices.ContainsFunc(fixes, func(f otherFix) bool {
		return f.Release != release && f.EVR.Version == installed.Version &&
			CompareEVR(EVR{Version: f.EVR.Version, Release: undist(f.EVR.Release)}, mine) <= 0
	})
}

// changelogIDs returns the CVE ids the changelogs of pkgs name.
func changelogIDs(changelogs map[string][]string, pkgs []inventory.Package) map[string]bool {
	out := map[string]bool{}
	for _, p := range pkgs {
		for _, id := range changelogs[p.Name] {
			out[id] = true
		}
	}
	return out
}

// evidence says who ties the vulnerability to the source package: the
// first build of each other release that fixes it, the open tracker bugs
// and Red Hat's newest release.
func (d *unfixedData) evidence(name, id string, release int) string {
	var parts []string
	first := map[int]otherFix{}
	for _, f := range d.fixes[name][id] {
		if f.Release == release {
			continue
		}
		if cur, ok := first[f.Release]; !ok || CompareEVR(f.EVR, cur.EVR) < 0 {
			first[f.Release] = f
		}
	}
	var fedora []string
	for _, r := range slices.Sorted(func(yield func(int) bool) {
		for r := range first {
			if !yield(r) {
				return
			}
		}
	}) {
		if len(fedora) == 0 {
			fedora = append(fedora, fmt.Sprintf("Fedora %d fixed it in %s", r, first[r].NVR))
		} else {
			fedora = append(fedora, fmt.Sprintf("Fedora %d in %s", r, first[r].NVR))
		}
	}
	if len(fedora) > 0 {
		parts = append(parts, strings.Join(fedora, ", "))
	}
	var bugs []string
	for _, t := range d.trackers[name][id] {
		if covers(t, release) {
			bugs = append(bugs, strconv.Itoa(t.Bug))
		}
	}
	switch len(bugs) {
	case 0:
	case 1:
		parts = append(parts, "Fedora bug "+bugs[0]+" is open")
	default:
		parts = append(parts, "Fedora bugs "+strings.Join(bugs, ", ")+" are open")
	}
	if r, ok := newestRedHat(d.redHat[name], id); ok {
		switch r.FixState {
		case findings.FixAvailable:
			parts = append(parts, r.Source+" fixed it in "+strings.TrimPrefix(r.FixedIn, "0:"))
		case findings.FixNone:
			parts = append(parts, r.Source+" has not fixed it")
		case findings.FixWontFix:
			parts = append(parts, r.Source+" will not fix it")
		default:
			parts = append(parts, r.Source+" lists it")
		}
	}
	return strings.Join(parts, "; ")
}

// newestRedHat returns the record of id for Red Hat's newest release.
func newestRedHat(rs []findings.Record, id string) (findings.Record, bool) {
	var best findings.Record
	bestMajor := -1
	for _, r := range rs {
		if r.ID != id {
			continue
		}
		major, _ := strconv.Atoi(strings.TrimPrefix(r.Source, "Red Hat "))
		if major > bestMajor {
			best, bestMajor = r, major
		}
	}
	return best, bestMajor >= 0
}

// noRange says why vsec cannot tell whether a version is affected.
func noRange(products map[string]bool) string {
	if len(products) == 0 {
		return "NVD has no product that matches this package, so the installed version cannot be checked"
	}
	return "NVD does not list the affected versions yet"
}

// nvdLists says which versions NVD gives as affected.
func nvdLists(rng string) string {
	return "NVD lists versions " + rng + " as affected"
}

// sentences joins the parts of a record's note that are not empty, each a
// sentence without its period. Evidence holds several, separated by "; ".
func sentences(parts ...string) string {
	return strings.ReplaceAll(joinNotes(parts...), "; ", ". ") + "."
}

// joinNotes joins the parts of the evidence that are not empty.
func joinNotes(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "; ")
}

// joinRanges writes the ranges of records as one.
func joinRanges(rs []findings.Record) string {
	var parts []string
	for _, r := range rs {
		parts = append(parts, r.Range)
	}
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), " || ")
}

// affectedRange returns the first of ranges that version is in, and whether
// any range could be read: with none, vsec cannot tell.
func affectedRange(version string, ranges []findings.Record) (*findings.Record, bool) {
	decided := false
	for i, r := range ranges {
		in, ok := inConstraint(version, r.Range)
		if !ok {
			continue
		}
		decided = true
		if in {
			return &ranges[i], true
		}
	}
	return nil, decided
}

// inConstraint reports whether version is in a range as Grype's database
// writes it, such as ">= 3.5.0, < 3.5.10 || >= 4.0.0, < 4.0.4", comparing
// with rpmvercmp. ok is false when the range cannot be read.
func inConstraint(version, constraint string) (in, ok bool) {
	for alt := range strings.SplitSeq(constraint, "||") {
		match, parsed := true, false
		for part := range strings.SplitSeq(alt, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			op, v := splitOp(part)
			if op == "" || v == "" {
				return false, false
			}
			parsed = true
			c := rpmvercmp(preRelease(version), preRelease(v))
			switch op {
			case ">=":
				match = match && c >= 0
			case ">":
				match = match && c > 0
			case "<=":
				match = match && c <= 0
			case "<":
				match = match && c < 0
			case "=", "==":
				match = match && c == 0
			}
		}
		if !parsed {
			return false, false
		}
		if match {
			return true, true
		}
	}
	return false, true
}

// preReleaseSuffix matches a pre-release at the end of an upstream
// version as NVD writes it: 0.9-rc1, 2.0.0-beta.2, 1.4rc3.
var preReleaseSuffix = regexp.MustCompile(`(?i)[-_.]?(alpha|beta|pre|rc)\.?(\d*)$`)

// preRelease writes a pre-release with RPM's tilde, which sorts it before
// the release, as Fedora writes avahi 0.9~rc2: rpmvercmp reads 0.9-rc1 as
// later than 0.9, and than 0.9~rc2.
func preRelease(v string) string {
	if strings.Contains(v, "~") {
		return v
	}
	return preReleaseSuffix.ReplaceAllString(v, "~$1$2")
}

// splitOp splits a comparison such as "< 3.5.10" into its operator and version.
func splitOp(s string) (string, string) {
	for _, op := range []string{">=", "<=", "==", ">", "<", "="} {
		if v, ok := strings.CutPrefix(s, op); ok {
			return op, strings.TrimSpace(v)
		}
	}
	return "", ""
}
