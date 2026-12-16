package fedora

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/display"
)

// testingStatuses are Bodhi's states of an update on its way to stable:
// submitted, which enters testing with the next push, and in testing.
var testingStatuses = []string{"pending", "testing"}

// recentUpdates is how many of a package's last updates an estimate looks
// at, and minUpdates how few say too little for one.
const (
	recentUpdates = 10
	minUpdates    = 3
)

// pushHour is when Fedora's daily push to testing and stable runs, in UTC:
// most land between 01:00 and 02:30.
const pushHour = 1

// testingKey is the key in fedora_meta of when the updates in testing of a
// release were read.
func testingKey(release int) string { return "testing-" + strconv.Itoa(release) }

// fetchTesting returns the updates of release on their way to stable that
// can name a CVE: every security update, and those of other types whose
// title or notes name one, which Bodhi's feed finds (345 updates of Fedora 44
// in 2 s, where their JSON takes 40 s). An update pushed to stable between
// two pages can hide another; the next sync finds it.
func (p *Pool) fetchTesting(ctx context.Context, release int) ([]bodhiUpdate, error) {
	query := func(rows, page int) url.Values {
		return url.Values{"releases": {"F" + strconv.Itoa(release)}, "status": testingStatuses,
			"rows_per_page": {strconv.Itoa(rows)}, "page": {strconv.Itoa(page)}}
	}
	seen := map[string]bool{}
	var out []bodhiUpdate
	add := func(us []bodhiUpdate) {
		for _, u := range us {
			if !seen[u.Alias] {
				seen[u.Alias] = true
				out = append(out, u)
			}
		}
	}
	for page := 1; ; page++ {
		q := query(jsonRows, page)
		q.Set("type", "security")
		us, err := p.getUpdates(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("security updates of Fedora %d in testing: %w", release, err)
		}
		add(us)
		if len(us) < jsonRows {
			break
		}
	}
	var rest []string
	for page := 1; ; page++ {
		all, named, err := p.readFeed(ctx, query(feedRows, page))
		if err != nil {
			return nil, fmt.Errorf("updates of Fedora %d in testing: %w", release, err)
		}
		for _, alias := range named {
			if !seen[alias] && !slices.Contains(rest, alias) {
				rest = append(rest, alias)
			}
		}
		if len(all) < feedRows {
			break
		}
	}
	for batch := range slices.Chunk(rest, jsonRows) {
		us, err := p.fetchAliases(ctx, batch)
		if err != nil {
			return nil, err
		}
		add(us)
	}
	return out, nil
}

// storeTesting replaces the stored updates in testing of the release, and
// returns how many name a CVE. One that reached stable while the sync ran is
// in both tables until the next sync; Match then decides.
func (s *Source) storeTesting(ctx context.Context, updates []bodhiUpdate) (int, error) {
	kept := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM fedora_testing WHERE release = ?`, s.release); err != nil {
			return fmt.Errorf("clear the updates in testing of Fedora %d: %w", s.release, err)
		}
		for _, u := range updates {
			n, err := writeTesting(ctx, tx, s.release, u)
			if err != nil {
				return err
			}
			if n > 0 {
				kept++
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO fedora_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			testingKey(s.release), formatStored(s.now()))
		if err != nil {
			return fmt.Errorf("record when the updates in testing of Fedora %d were read: %w", s.release, err)
		}
		return nil
	})
	return kept, err
}

// writeTesting stores the CVEs that an update in testing names, one row per
// build and CVE, and returns how many rows. A CVE tied to none of its builds
// is stored for each, with tied 0.
func writeTesting(ctx context.Context, tx *sql.Tx, release int, u bodhiUpdate) (int, error) {
	// An update that reached stable since it was listed is in fedora_updates.
	if !slices.Contains(testingStatuses, u.Status) {
		return 0, nil
	}
	days, needed := 0, 0
	if u.Autotime {
		days = u.StableDays
	}
	if u.Autokarma {
		needed = u.StableKarma
	}
	builds, attrs, _ := attribute(u)
	n := 0
	for _, a := range attrs {
		for _, b := range builds {
			if a.Build != "" && a.Build != b.NVR {
				continue
			}
			_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO fedora_testing(alias, release, build, name, epoch, version, rel, cve, severity, tied, entered, queued, stable_days, votes, votes_needed)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				u.Alias, release, b.NVR, b.Name, b.EVR.Epoch, b.EVR.Version, b.EVR.Release, a.CVE, u.Severity, a.Build != "",
				formatStored(parseBodhiTime(u.DateTesting)), u.Request == "stable", days, u.Karma, needed)
			if err != nil {
				return n, fmt.Errorf("write %s of %s, in testing: %w", a.CVE, u.Alias, err)
			}
			n++
		}
	}
	return n, nil
}

// testingVersion identifies the stored updates in testing of a release; ""
// when there are none.
func testingVersion(ctx context.Context, db *sql.DB, release int) (string, error) {
	rows, err := db.QueryContext(ctx, `SELECT alias, build, cve, severity, tied, entered, queued, stable_days, votes, votes_needed
		FROM fedora_testing WHERE release = ? ORDER BY alias, build, cve`, release)
	if err != nil {
		return "", fmt.Errorf("read the updates in testing of Fedora %d: %w", release, err)
	}
	defer closeRows(ctx, rows)
	h := sha256.New()
	n := 0
	for rows.Next() {
		var alias, build, cve, severity, entered string
		var tied, queued bool
		var days, votes, needed int
		if err := rows.Scan(&alias, &build, &cve, &severity, &tied, &entered, &queued, &days, &votes, &needed); err != nil {
			return "", fmt.Errorf("read the updates in testing of Fedora %d: %w", release, err)
		}
		_, _ = fmt.Fprintln(h, alias, build, cve, severity, tied, entered, queued, days, votes, needed)
		n++
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("read the updates in testing of Fedora %d: %w", release, err)
	}
	if n == 0 {
		return "", nil
	}
	return hex.EncodeToString(h.Sum(nil))[:12], nil
}

// testingFix is a build that an update on its way to stable gives as the fix
// of a vulnerability.
type testingFix struct {
	Alias        string
	Severity     string // Bodhi's rating of the update
	NVR          string
	EVR          EVR
	EpochUnknown bool // Bodhi gave epoch 0 for a package that has one elsewhere
	Tied         bool // the update ties the vulnerability to this build, not only to the whole update
	Entered      time.Time
	Queued       bool // it leaves testing with the next push
	StableDays   int  // days in testing after which Bodhi pushes it by itself; 0 for never
	Votes        int  // testers' votes, and how many push it at once; 0 for never
	VotesNeeded  int
}

// loadTesting reads the stored updates in testing of every release, and when
// each release's were read.
func (d *unfixedData) loadTesting(ctx context.Context, db *sql.DB) error {
	d.testing, d.testingRead, d.paces = map[int]map[string]map[string][]testingFix{}, map[int]bool{}, map[string]pace{}
	rows, err := db.QueryContext(ctx, `SELECT release, alias, build, name, epoch, version, rel, cve, severity, tied, entered, queued, stable_days, votes, votes_needed,
			epoch = 0 AND name IN (SELECT name FROM fedora_builds WHERE epoch > 0)
		FROM fedora_testing ORDER BY alias`)
	if err != nil {
		return fmt.Errorf("read Fedora's updates in testing: %w", err)
	}
	defer closeRows(ctx, rows)
	for rows.Next() {
		var release int
		var f testingFix
		var name, id, entered string
		if err := rows.Scan(&release, &f.Alias, &f.NVR, &name, &f.EVR.Epoch, &f.EVR.Version, &f.EVR.Release, &id, &f.Severity, &f.Tied, &entered,
			&f.Queued, &f.StableDays, &f.Votes, &f.VotesNeeded, &f.EpochUnknown); err != nil {
			return fmt.Errorf("read Fedora's updates in testing: %w", err)
		}
		f.Entered = parseStored(entered)
		if d.testing[release] == nil {
			d.testing[release] = map[string]map[string][]testingFix{}
		}
		if d.testing[release][name] == nil {
			d.testing[release][name] = map[string][]testingFix{}
		}
		d.testing[release][name][id] = append(d.testing[release][name][id], f)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read Fedora's updates in testing: %w", err)
	}
	read, err := db.QueryContext(ctx, `SELECT key FROM fedora_meta WHERE key LIKE 'testing-%'`)
	if err != nil {
		return fmt.Errorf("read when Fedora's updates in testing were read: %w", err)
	}
	defer closeRows(ctx, read)
	for read.Next() {
		var key string
		if err := read.Scan(&key); err != nil {
			return fmt.Errorf("read when Fedora's updates in testing were read: %w", err)
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(key, "testing-")); err == nil {
			d.testingRead[n] = true
		}
	}
	return read.Err()
}

// inTesting returns the lowest build in testing that fixes id, for an
// installed build of the source package name; a build tied to id comes before
// one whose update only names it.
func (d *unfixedData) inTesting(name, id string, release int, installed EVR) (testingFix, bool) {
	var best testingFix
	found := false
	for _, f := range d.testing[release][name][id] {
		if f.EpochUnknown {
			f.EVR.Epoch = installed.Epoch
		}
		if !found || (f.Tied && !best.Tied) || (f.Tied == best.Tied && CompareEVR(f.EVR, best.EVR) < 0) {
			best, found = f, true
		}
	}
	return best, found
}

// pace is how long the last updates of a package spent in testing.
type pace struct {
	updates int
	median  time.Duration
}

// paceOf returns how long the last security updates of the source package
// name spent in testing, in any release that tests its updates. It predicts
// better than the days Bodhi waits at most: over 852 updates of Fedora 43
// and 44 it was 2.0 days off on average, the other 3.7.
func (d *unfixedData) paceOf(ctx context.Context, db *sql.DB, name string) (pace, error) {
	if p, ok := d.paces[name]; ok {
		return p, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT u.alias, json_extract(u.raw, '$.date_testing'), json_extract(u.raw, '$.date_stable')
		FROM fedora_builds b JOIN fedora_updates u ON u.alias = b.alias
		WHERE b.name = ? AND json_extract(u.raw, '$.stable_days') > 0
			AND json_extract(u.raw, '$.date_testing') IS NOT NULL AND json_extract(u.raw, '$.date_stable') IS NOT NULL
		ORDER BY u.date_pushed DESC LIMIT ?`, name, recentUpdates)
	if err != nil {
		return pace{}, fmt.Errorf("read how long updates of %s were in testing: %w", name, err)
	}
	defer closeRows(ctx, rows)
	var took []time.Duration
	for rows.Next() {
		var alias, entered, stable string
		if err := rows.Scan(&alias, &entered, &stable); err != nil {
			return pace{}, fmt.Errorf("read how long updates of %s were in testing: %w", name, err)
		}
		took = append(took, parseBodhiTime(&stable).Sub(parseBodhiTime(&entered)))
	}
	if err := rows.Err(); err != nil {
		return pace{}, fmt.Errorf("read how long updates of %s were in testing: %w", name, err)
	}
	p := pace{updates: len(took), median: median(took)}
	d.paces[name] = p
	return p, nil
}

// lagOf returns how long after NVD published a CVE the release's last
// updates of the source package name fixed it: the median over updates of
// each update's own, so that one that fixes ten CVEs counts once.
func (d *unfixedData) lagOf(name string, release int) pace {
	first := map[string]otherFix{} // id → the first update that fixes it
	for id, fs := range d.fixes[name] {
		for _, f := range fs {
			if cur, ok := first[id]; f.Release == release && !f.Pushed.IsZero() && (!ok || f.Pushed.Before(cur.Pushed)) {
				first[id] = f
			}
		}
	}
	type update struct {
		pushed time.Time
		took   []time.Duration
	}
	byAlias := map[string]*update{}
	for id, f := range first {
		p := d.published[id]
		if p.IsZero() {
			continue
		}
		u := byAlias[f.Alias]
		if u == nil {
			u = &update{pushed: f.Pushed}
			byAlias[f.Alias] = u
		}
		u.took = append(u.took, max(0, f.Pushed.Sub(p)))
	}
	var us []*update
	for _, u := range byAlias {
		us = append(us, u)
	}
	slices.SortFunc(us, func(a, b *update) int { return b.pushed.Compare(a.pushed) })
	var took []time.Duration
	for _, u := range us[:min(len(us), recentUpdates)] {
		took = append(took, median(u.took))
	}
	return pace{updates: len(took), median: median(took)}
}

// releaseFixes returns the CVEs that updates of release fix in the source
// package name.
func (d *unfixedData) releaseFixes(name string, release int) []string {
	var out []string
	for id, fs := range d.fixes[name] {
		if slices.ContainsFunc(fs, func(f otherFix) bool { return f.Release == release }) {
			out = append(out, id)
		}
	}
	return out
}

func median(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	ds = slices.Clone(ds)
	slices.Sort(ds)
	if n := len(ds); n%2 == 0 {
		return (ds[n/2-1] + ds[n/2]) / 2
	}
	return ds[len(ds)/2]
}

// daysText writes a duration in days: "1 day", "under a day".
func daysText(d time.Duration) string {
	n := int(d.Round(24*time.Hour) / (24 * time.Hour))
	if n == 0 {
		return "under a day"
	}
	return display.Plural(n, "days")
}

// nextPush returns when Fedora's next daily push after t runs.
func nextPush(t time.Time) time.Time {
	t = t.UTC()
	p := time.Date(t.Year(), t.Month(), t.Day(), pushHour, 0, 0, 0, time.UTC)
	if !p.After(t) {
		p = p.AddDate(0, 0, 1)
	}
	return p
}

// testingOutlook says which update in testing fixes a vulnerability of the
// source package name, and when to expect it in stable: expected is zero
// when nothing gives a date.
//
// Bodhi pushes an update to stable when testers vote for it, or by itself
// after StableDays, each with the next daily push. So the date is the usual
// one for the package, at most Bodhi's own; once the usual one has passed,
// Bodhi's.
func testingOutlook(name string, f testingFix, p pace, now time.Time) (text string, expected time.Time) {
	day := func(t time.Time) string { return t.UTC().Format(time.DateOnly) }
	head := "Fix in testing: "
	if !f.Tied {
		head = "Possible fix in testing, in an update of several packages: "
	}
	entered, since := f.Entered, " since "+day(f.Entered)
	if entered.IsZero() {
		entered, since = nextPush(now), ", submitted and entering testing with Fedora's next daily push"
	}
	votes := ""
	if f.VotesNeeded > 0 && !f.Queued {
		votes = fmt.Sprintf(", %d of %s", f.Votes, display.Plural(f.VotesNeeded, "votes"))
	}
	text = head + f.NVR + since + " (" + f.Alias + votes + "). "
	if f.Queued {
		expected = nextPush(now)
		return text + "It is queued for stable: expected " + day(expected) + ", with Fedora's next daily push.", expected
	}
	var limit time.Time
	if f.StableDays > 0 {
		limit = nextPush(entered.AddDate(0, 0, f.StableDays))
	}
	why := ""
	if p.updates >= minUpdates {
		if e := entered.Add(p.median); day(e) >= day(now) && (limit.IsZero() || e.Before(limit)) {
			expected = e
			why = fmt.Sprintf(", as the last %d updates of %s spent a median of %s in testing", p.updates, name, daysText(p.median))
		}
	}
	switch {
	case expected.IsZero() && day(limit) >= day(now):
		return text + "Expected in stable by " + day(limit) + ", unless testers vote against it.", limit
	case expected.IsZero():
		return text + "Its maintainer decides when it moves to stable.", time.Time{}
	case !limit.IsZero() && day(limit) != day(expected):
		why += "; by " + day(limit) + " at the latest, unless testers vote against it"
	}
	return text + "Expected in stable about " + day(expected) + why + ".", expected
}

// waitOutlook says that no update in testing names a vulnerability of the
// source package name, and how long the release usually takes to fix one.
func waitOutlook(name string, release int, lag pace) string {
	text := fmt.Sprintf("No Fedora %d update in testing names it either, so there is no date.", release)
	if lag.updates >= minUpdates {
		text += fmt.Sprintf(" As a guide, Fedora %d's last %d %s updates with CVE fixes came a median of %s after NVD published the CVEs.", release, lag.updates, name, daysText(lag.median))
	}
	return text
}
