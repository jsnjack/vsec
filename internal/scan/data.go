// Package scan runs `vsec scan` and `vsec rescan`: it decides what to
// inventory, takes and saves inventories, matches them, and records the history.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/govuln"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
	"github.com/jsnjack/vsec/internal/releases"
	"github.com/jsnjack/vsec/internal/store"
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
	Started  time.Time // when the command started: an inventory saved since was taken by it
}

// Data is the vulnerability data of the newest snapshot, opened once per command.
type Data struct {
	Snapshot *store.Snapshot
	Grype    *engine.DB
	Fedora   *fedora.Matcher
	GoDB     string
	// Evidence makes each match keep the records that name its packages and
	// the matches rules set aside, chosen by their ids, for vsec explain and
	// the HTML report's lookup; nil keeps none, KeepAll every one.
	Evidence func(ids []string) bool
	store    *store.Store

	mu      sync.Mutex
	missing map[int]bool   // Fedora releases without data, reported once
	stale   map[int]string // Fedora releases whose last sync is too old, and how old
	// govulns holds a place for each govulncheck run, so that the binaries
	// of one inventory, such as the 88 of a host, run in parallel while all
	// inventories together run no more than Workers at a time.
	govulns chan struct{}
}

// OpenData opens the data of the newest snapshot and refuses data older than the
// configured limit.
func OpenData(ctx context.Context, env *Env) (*Data, error) {
	snap, err := env.Store.LatestSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if snap == nil {
		return nil, datasync.WithFix(errors.New("no vulnerability data yet"), "run vsec update")
	}
	snap.MatchedBy = env.Version
	stale, err := CheckFresh(snap, time.Duration(env.Config.MaxAge), time.Now())
	if err != nil {
		return nil, err
	}
	if err := fedora.Migrate(ctx, env.Store.DataDB()); err != nil {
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
	return &Data{Snapshot: snap, Grype: db, Fedora: fedora.NewMatcher(env.Store), GoDB: godb, store: env.Store, missing: map[int]bool{}, stale: stale,
		govulns: make(chan struct{}, Workers)}, nil
}

// Holds is store.Options.Holds for the data under cacheDir: a
// vulnerabilities.db from another machine describes the Grype and Go
// databases of that machine, which this one may lack or have in another
// version, and tracker bugs of the packages that machine scanned.
func Holds(cacheDir string) func(context.Context, *store.Store, store.SourceState) (bool, error) {
	return func(ctx context.Context, st *store.Store, src store.SourceState) (bool, error) {
		switch src.Name {
		case engine.DBSourceID:
			return src.Version == engine.InstalledVersion(engine.DBDir(cacheDir)), nil
		case govuln.SourceID:
			return src.Version == govuln.InstalledVersion(filepath.Join(cacheDir, "govulndb")), nil
		case fedora.TrackerSourceID:
			return fedora.TrackersRead(ctx, st)
		}
		return true, nil
	}
}

// Close closes the Grype database.
func (d *Data) Close() error { return d.Grype.Close() }

// UpdateReason says why the data needs an update before a match, or "" when
// it does not: there is none yet, the last update was more than maxAge ago,
// or CheckFresh would refuse a source that the last update could not
// refresh. A Fedora release that the last update could not refresh waits for
// the next one, as CheckFresh only warns about it.
func UpdateReason(snap *store.Snapshot, maxAge time.Duration, now time.Time) string {
	if snap == nil {
		return "no vulnerability data yet"
	}
	if age := now.Sub(snap.Time); age > maxAge {
		return "last updated " + hoursMinutes(age) + " ago"
	}
	if _, err := CheckFresh(snap, maxAge, now); err != nil {
		return err.Error()
	}
	return ""
}

// hoursMinutes writes d to the minute, as 5h12m, 4h or 25m.
func hoursMinutes(d time.Duration) string {
	s := strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
	if h, ok := strings.CutSuffix(s, "h0m"); ok {
		return h + "h"
	}
	return s
}

// CheckFresh fails when the Grype or Go database was not refreshed within
// maxAge, or when the Grype database itself is older than Grype accepts. A
// Fedora release that is stale or was never synced does not stop a scan: it
// matters only to images of that release, so it is returned, release → how
// old, and reported per image. The package releases never stop one.
func CheckFresh(snap *store.Snapshot, maxAge time.Duration, now time.Time) (map[int]string, error) {
	var stale []string
	fedoraStale := map[int]string{}
	for _, src := range snap.Sources {
		var problem string
		if src.Name == releases.SourceID {
			continue // it only chooses which fixed version to name
		}
		switch {
		case src.CheckedAt.IsZero():
			problem = "never updated"
		case now.Sub(src.CheckedAt) > maxAge:
			problem = fmt.Sprintf("%s old", now.Sub(src.CheckedAt).Round(time.Hour))
		}
		if n, ok := strings.CutPrefix(src.Name, "fedora-"); ok {
			if release, err := strconv.Atoi(n); err == nil {
				if problem != "" {
					fedoraStale[release] = problem
				}
				continue
			}
		}
		if problem != "" {
			stale = append(stale, src.Name+" ("+problem+")")
		}
		if src.Name == engine.DBSourceID && !src.DataTime.IsZero() && now.Sub(src.DataTime) > engine.MaxDBAge {
			stale = append(stale, fmt.Sprintf("grype-db (built %s ago)", now.Sub(src.DataTime).Round(time.Hour)))
		}
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		return nil, datasync.WithFix(fmt.Errorf("vulnerability data is older than %s: %s", maxAge, strings.Join(stale, ", ")), "run vsec update")
	}
	return fedoraStale, nil
}

// goFile is a Go binary or extract on disk and its path in the image.
type goFile struct {
	File string
	Path string
}

// unit is one inventory to match.
type unit struct {
	ID         string // inventory id; "" when not saved
	Kind       string // inventory kind: image, source or artifact
	Location   string
	SBOM       []byte // Syft JSON
	Packages   []inventory.Package
	Distro     inventory.Distro
	GoFiles    []goFile
	Source     []findings.Finding // govulncheck source-mode results
	Vendored   []inventory.Package
	NotShipped []string
	TestOnly   []inventory.ModuleRef
	Changelogs map[string][]string // CVE ids that each RPM's changelog names
	// ChangelogsUnread says why Changelogs lacks RPMs, as for an image saved
	// before vsec read every RPM's changelog; "" when it has them all.
	ChangelogsUnread string
	ThirdParty       inventory.ThirdParty // the RPMs the distribution did not build and what is inside them
	Unread           string               // why what is inside them could not be read now, for an inventory saved before vsec read it
	From             string               // where its SBOM came from when not saved: report.SBOMUnsaved, or report.SBOMFile for an SBOM given as the target
}

// matched is the result of matching one unit.
type matched struct {
	Result   findings.Result
	Warnings []string
	Records  []findings.Record   // with Data.Evidence: the records that name its packages
	SetAside []findings.SetAside // with Data.Evidence: the matches rules kept out of Result
}

// KeepAll keeps every record and match, as Data.Evidence.
func KeepAll([]string) bool { return true }

// match runs every matcher on u and merges their findings.
func (d *Data) match(ctx context.Context, u unit) (matched, error) {
	var out matched
	grype, aside, err := d.Grype.MatchSetAside(ctx, u.SBOM, u.Location)
	if err != nil {
		return out, err
	}
	if d.Evidence != nil {
		if out.Records, err = d.Grype.Records(ctx, u.SBOM, u.Location, d.Evidence); err != nil {
			return out, err
		}
	}
	in := findings.Input{Inventory: u.ID, Location: u.Location, Packages: u.Packages, Grype: grype, NotShipped: u.NotShipped, TestOnly: u.TestOnly,
		ThirdPartyRPMs: map[string]bool{}}
	for _, r := range u.ThirdParty.RPMs {
		in.ThirdPartyRPMs[r.Name] = true
	}
	release, note := fedoraRelease(u.Distro, u.Packages)
	if note != "" {
		out.Warnings = append(out.Warnings, note)
	}
	if release > 0 {
		ok, err := d.Fedora.HasData(ctx, release)
		if err != nil {
			return out, err
		}
		if ok {
			in.FedoraData = true
			res, err := d.Fedora.MatchDetailed(ctx, release, u.Packages, u.Location)
			if err != nil {
				return out, err
			}
			for _, m := range res.Missing {
				in.Fedora = append(in.Fedora, m.Finding)
			}
			for _, m := range res.FixedInInstalled {
				in.FedoraFixed = append(in.FedoraFixed, m.Finding)
			}
			elsewhere, err := d.Fedora.FixedElsewhere(ctx, release, u.Packages)
			if err != nil {
				return out, err
			}
			in.FedoraFixed = append(in.FedoraFixed, elsewhere...)
			changelog := changelogFixes(u.Changelogs)
			in.FedoraFixed = append(in.FedoraFixed, changelog...)
			unfixed, err := d.Fedora.Unfixed(ctx, release, u.Packages, u.Location, u.Changelogs, d.Grype)
			if err != nil {
				return out, err
			}
			in.FedoraUnfixed = unfixed.Findings
			if n := len(unfixed.Findings); n > 0 && u.ChangelogsUnread != "" {
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s: %s with no Fedora %d fix yet are not checked against the RPMs' changelogs, which may list a fix, because %s",
					u.Location, display.Plural(countIDs(unfixed.Findings), "vulnerabilities"), release, u.ChangelogsUnread))
			}
			if d.Evidence != nil {
				out.Records = append(out.Records, keepRecords(res.Records(release), d.Evidence)...)
				out.Records = append(out.Records, keepRecords(notedRecords(elsewhere, u.Packages, fedora.UpdatesSource(release), "Fedora fixed it in the same build for another release."), d.Evidence)...)
				out.Records = append(out.Records, keepRecords(notedRecords(changelog, u.Packages, "the RPM's changelog", "The changelog of the installed RPM lists it as fixed."), d.Evidence)...)
				out.Records = append(out.Records, keepRecords(unfixed.Records, d.Evidence)...)
			}
			if age := d.stale[release]; age != "" {
				out.Warnings = append(out.Warnings, fmt.Sprintf("Fedora %d data is %s: the last vsec update could not sync it, so the newest fixes may be missing", release, age))
			}
		} else if w := d.fedoraMissing(ctx, release); w != "" {
			out.Warnings = append(out.Warnings, w)
		}
	}
	if in.Govuln, err = d.scanGoFiles(ctx, u); err != nil {
		return out, err
	}
	in.Govuln = append(in.Govuln, u.Source...)
	if in.ThirdParty, err = d.matchThirdParty(ctx, u, &out); err != nil {
		return out, err
	}
	if len(u.Vendored) > 0 {
		vf, vr, err := d.Grype.MatchPackages(ctx, u.Vendored, u.Location, d.Evidence)
		if err != nil {
			return out, err
		}
		for i := range vf {
			vf[i].Matchers = []string{findings.MatcherVendored}
		}
		in.Grype = append(in.Grype, vf...)
		out.Records = append(out.Records, vr...)
	}
	if d.Evidence != nil {
		unranged, err := d.unranged(ctx, u)
		if err != nil {
			return out, err
		}
		out.Records = append(out.Records, unranged...)
	}
	out.Result = findings.Merge(in)
	if err := d.stableFixes(ctx, out.Result.Findings); err != nil {
		return out, err
	}
	if err := d.Grype.Enrich(out.Result.Findings); err != nil {
		return out, err
	}
	if d.Evidence != nil {
		for _, a := range append(aside, out.Result.SetAside...) {
			if d.Evidence(append([]string{a.ID}, a.Aliases...)) {
				out.SetAside = append(out.SetAside, a)
			}
		}
		for i := range out.Records {
			out.Records[i].Inventory = u.ID
		}
		for i := range out.SetAside {
			out.SetAside[i].Inventory, out.SetAside[i].Location = u.ID, u.Location
		}
	}
	return out, nil
}

// matchThirdParty matches the software found inside the RPMs the
// distribution did not build, by the CPEs of NVD's data, and warns about
// such RPMs whose contents were not read.
func (d *Data) matchThirdParty(ctx context.Context, u unit, out *matched) ([]findings.Finding, error) {
	if u.ThirdParty.Unread {
		for _, t := range u.thirdParty() {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s: the third-party RPM %s %s is not checked, as %s", u.Location, t.Name, t.Version, t.Inside()))
		}
		return nil, nil
	}
	owner := map[string]string{}
	var pkgs []inventory.Package
	for _, p := range u.ThirdParty.Packages() {
		if len(p.CPEs) > 0 {
			pkgs = append(pkgs, p)
			owner[p.Name+"\x00"+p.Version] = p.RPM
		}
	}
	if len(pkgs) == 0 {
		return nil, nil
	}
	fs, rs, err := d.Grype.MatchPackages(ctx, pkgs, u.Location, d.Evidence)
	if err != nil {
		return nil, fmt.Errorf("match the contents of third-party RPMs: %w", err)
	}
	for i := range fs {
		fs[i].RPM, fs[i].ThirdPartyRPM = owner[fs[i].Package+"\x00"+fs[i].Version], true
	}
	out.Records = append(out.Records, rs...)
	return fs, nil
}

// keepRecords returns the records keep chooses by their ids.
func keepRecords(rs []findings.Record, keep func([]string) bool) []findings.Record {
	var out []findings.Record
	for _, r := range rs {
		if keep(append([]string{r.ID}, r.Aliases...)) {
			out = append(out, r)
		}
	}
	return out
}

// notedRecords turns the ids that Fedora names as fixed in an installed
// build without a range, in another release's update or in the RPM's
// changelog, into records that say how. A changelog's ids name the RPM
// alone, so its version comes from pkgs.
func notedRecords(fs []findings.Finding, pkgs []inventory.Package, source, note string) []findings.Record {
	versions := map[string]string{}
	for _, p := range pkgs {
		if p.Ecosystem == inventory.RPM {
			versions[p.Name] = p.Version
		}
	}
	out := make([]findings.Record, len(fs))
	for i, f := range fs {
		if f.Version == "" {
			f.Version = versions[f.Package]
		}
		out[i] = findings.Record{Finding: f, Source: source, Note: note}
	}
	return out
}

// scanGoFiles runs govulncheck on each Go binary of u, in parallel within the
// limit d.govulns sets. A binary it cannot scan fails the whole inventory:
// recording the findings without that binary's would mark them gone.
func (d *Data) scanGoFiles(ctx context.Context, u unit) ([]findings.Finding, error) {
	results := make([][]findings.Finding, len(u.GoFiles))
	errs := make([]error, len(u.GoFiles))
	var wg sync.WaitGroup
	for i, g := range u.GoFiles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d.govulns != nil {
				select {
				case d.govulns <- struct{}{}:
					defer func() { <-d.govulns }()
				case <-ctx.Done():
					errs[i] = ctx.Err()
					return
				}
			}
			fs, err := govuln.ScanBinary(ctx, d.GoDB, g.File)
			for j := range fs {
				fs[j].Location, fs[j].Paths = u.Location, []string{g.Path}
			}
			results[i], errs[i] = fs, err
		}()
	}
	wg.Wait()
	var out []findings.Finding
	var failed []error
	for i, g := range u.GoFiles {
		if errs[i] != nil {
			failed = append(failed, fmt.Errorf("govulncheck %s: %w", g.Path, errs[i]))
			continue
		}
		out = append(out, results[i]...)
	}
	switch {
	case len(failed) == 1:
		return nil, failed[0]
	case len(failed) > 1:
		return nil, fmt.Errorf("govulncheck failed on %d of %s; the first: %w", len(failed), display.Plural(len(u.GoFiles), "Go binaries"), failed[0])
	}
	return out, nil
}

// fedoraDistTag finds the Fedora release a package was built for in its
// release field, such as 44 in 8.18.0-6.fc44 or 2.43-9.fc44.1.
var fedoraDistTag = regexp.MustCompile(`\.fc(\d+)(?:[._~+]|$)`)

// fedoraRelease decides which Fedora release's data the RPMs of an inventory
// are matched against: the os-release VERSION_ID, checked against the release
// tags of the RPMs, or those tags alone when the image has no os-release. It
// returns 0 when most RPMs are not Fedora builds, and a note when the user
// should know how the release was decided or why it was not.
func fedoraRelease(d inventory.Distro, pkgs []inventory.Package) (int, string) {
	counts := map[int]int{}
	rpms, tagged, common := 0, 0, 0
	for _, p := range pkgs {
		if p.Ecosystem != inventory.RPM {
			continue
		}
		rpms++
		m := fedoraDistTag.FindStringSubmatch(p.Version)
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		counts[n]++
		tagged++
		if counts[n] > counts[common] || (counts[n] == counts[common] && n > common) {
			common = n
		}
	}
	// ELN images say Fedora but hold .eln builds, and a few .fcN ones among
	// them must not make them Fedora: most RPMs have to be Fedora builds.
	fedoraBuilds := tagged*2 > rpms
	switch {
	case d.ID == "fedora":
		v, err := strconv.Atoi(d.Version)
		switch {
		case err != nil && fedoraBuilds:
			return common, fmt.Sprintf("Fedora %q is not a release number; Fedora %d assumed from the release tags of %d RPMs", d.Version, common, counts[common])
		case err != nil:
			return 0, fmt.Sprintf("Fedora %q is not a release number and its RPMs are not Fedora builds; Grype's data used for them", d.Version)
		case rpms > 0 && !fedoraBuilds:
			return 0, fmt.Sprintf("the image says Fedora %d, but %s (.fcN), as in ELN; Grype's Fedora %d data used for them, which may not fit", v, fedoraShare(tagged, rpms), v)
		}
		return v, ""
	case d.ID == "" && fedoraBuilds:
		return common, fmt.Sprintf("no /etc/os-release; Fedora %d assumed from the release tags of %d of %d RPMs", common, counts[common], rpms)
	}
	return 0, ""
}

// fedoraShare says how many of an image's rpms RPMs are Fedora builds, when
// they are not most of them.
func fedoraShare(builds, rpms int) string {
	switch builds {
	case 0:
		return fmt.Sprintf("none of its %d RPMs is a Fedora build", rpms)
	case 1:
		return fmt.Sprintf("only 1 of its %d RPMs is a Fedora build", rpms)
	}
	return fmt.Sprintf("only %d of its %d RPMs are Fedora builds", builds, rpms)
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
	return fmt.Sprintf("Fedora %d: no data yet, Grype's Fedora data used instead; the next vsec update syncs it, and vsec rescan then matches saved inventories again", release)
}

// changelogFixes turns the CVE ids RPM changelogs name into fixes of those
// RPMs, for the language packages they own: Fedora names some patches only
// there (python3-pillow 12.3.0-6 "Backport fix for CVE-2026-112403").
func changelogFixes(changelogs map[string][]string) []findings.Finding {
	var out []findings.Finding
	for rpm, ids := range changelogs {
		for _, id := range ids {
			out = append(out, findings.Finding{Ecosystem: inventory.RPM, Package: rpm, ID: id, Matchers: []string{findings.MatcherFedora}, Data: findings.DataFedora})
		}
	}
	return out
}

// unitFromManifest reads a saved inventory for matching.
func unitFromManifest(m *inventory.Manifest) (unit, error) {
	u := unit{ID: m.ID, Kind: m.Kind, Location: m.Location, Distro: m.Distro, Vendored: m.Vendored, NotShipped: m.NotShipped, TestOnly: m.TestOnly}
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
	markTestOnly(u.Packages, m.TestOnly)
	for _, name := range m.Extracts() {
		if _, err := m.File(name); err != nil {
			return u, err
		}
		u.GoFiles = append(u.GoFiles, goFile{File: filepath.Join(m.Dir, filepath.FromSlash(name)), Path: m.Binaries[name]})
	}
	changelogs := inventory.ChangelogCVEsFile
	if !m.Has(changelogs) {
		changelogs, u.ChangelogsUnread = inventory.ChangelogFile, changelogsReason(m)
	}
	if m.Has(changelogs) {
		data, err := m.File(changelogs)
		if err != nil {
			return u, err
		}
		if err := json.Unmarshal(data, &u.Changelogs); err != nil {
			return u, fmt.Errorf("read RPM changelogs of %s: %w", m.ID, err)
		}
	}
	if u.ThirdParty, err = manifestThirdParty(m, s); err != nil {
		return u, err
	}
	u.Unread = unreadReason(m)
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

// manifestThirdParty returns the third-party RPMs of a saved inventory and
// what is inside them, or for an inventory saved before vsec read them, the
// RPMs its SBOM s lists, marked unread.
func manifestThirdParty(m *inventory.Manifest, s *engine.SBOM) (inventory.ThirdParty, error) {
	if !m.Has(inventory.ThirdPartyFile) {
		return s.ThirdParty(), nil
	}
	var t inventory.ThirdParty
	data, err := m.File(inventory.ThirdPartyFile)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(data, &t); err != nil {
		return t, fmt.Errorf("read third-party RPMs of %s: %w", m.ID, err)
	}
	return t, nil
}

// unreadReason says why what is inside the third-party RPMs of a saved
// inventory was not read: a scan of an image reads it once, and nothing can
// for an artifact, whose image or file vsec does not keep.
func unreadReason(m *inventory.Manifest) string {
	switch {
	case m.Unread != "":
		return m.Unread
	case m.Kind == inventory.KindImage:
		return "the image was saved before vsec read third-party RPMs; a scan of the image by its reference reads them once"
	}
	return "it was saved before vsec read third-party RPMs"
}

// changelogsReason says why a saved inventory has not every RPM's
// changelog.
func changelogsReason(m *inventory.Manifest) string {
	switch {
	case m.Unread != "":
		return m.Unread
	case m.Kind == inventory.KindImage:
		return "the image was saved before vsec read every RPM's changelog; a scan of the image by its reference reads them once"
	}
	return "it was saved before vsec read every RPM's changelog"
}

// countIDs counts the vulnerabilities of fs: their distinct ids.
func countIDs(fs []findings.Finding) int {
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
	}
	return len(ids)
}

// toolVersions records which tools took an inventory.
func toolVersions(version string) map[string]string {
	tools := engine.ToolVersions()
	tools["vsec"] = version
	return tools
}
