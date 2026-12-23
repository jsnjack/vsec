package fedora

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/store"
)

// BugzillaURL is Red Hat Bugzilla, where Red Hat files a tracker bug for
// each CVE and Fedora component it finds affected.
const BugzillaURL = "https://bugzilla.redhat.com"

// Bugzilla returns at most 20 bugs to a search without a login, whatever
// limit it asks for, so a search is read in pages of 20. A search names
// trackerBatch components, and trackerWorkers searches run at once: 201
// components took 16 requests and 5 seconds.
const (
	trackerPage    = 20
	trackerBatch   = 40
	trackerWorkers = 4
	trackerTries   = 3
)

// componentAge is how long a component no scan met stays in fedora_components.
const componentAge = 180 * 24 * time.Hour

// trackersKey is the version of the stored trackers in fedora_meta.
const trackersKey = "trackers"

// trackerIDs matches the CVE ids a tracker's summary starts with, as in
// "CVE-2026-23745 CVE-2026-23950 tar: various flaws [fedora-43]".
var trackerIDs = regexp.MustCompile(`^(?:CVE-\d{4}-\d{4,}[\s,]+)+`)

// trackerScope matches the releases a tracker covers, at the end of its
// summary: [fedora-all] or [fedora-44].
var trackerScope = regexp.MustCompile(`\[fedora-(all|\d+)\]\s*$`)

// TrackerSource reads the open tracker bugs that Red Hat files in Bugzilla
// for the Fedora components scans met: Red Hat found the CVE in the
// component, and no one closed the bug as fixed. Fedora's updates name
// fixes only, so these are the only record that Fedora has not fixed a CVE
// yet. Matcher.Unfixed counts a tracker as one source of three.
type TrackerSource struct {
	st     *store.Store
	db     *sql.DB // of st, with the trackers
	base   string
	client *http.Client
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration) error
}

// NewTrackerSource returns the source of Fedora's tracker bugs in the
// Bugzilla at base.
func NewTrackerSource(st *store.Store, base string) datasync.Source {
	return &TrackerSource{st: st, db: st.DataDB(), base: strings.TrimSuffix(base, "/"), client: &http.Client{Timeout: requestTimeout}, now: time.Now, sleep: sleepContext}
}

// TrackerSourceID names the tracker bugs in logs and the snapshot.
const TrackerSourceID = "fedora-trackers"

// ID names the source in logs and the snapshot.
func (s *TrackerSource) ID() string { return TrackerSourceID }

// Label names the source on a terminal.
func (s *TrackerSource) Label() string { return "Fedora tracker bugs" }

// tracker is one CVE of one open tracker bug.
type tracker struct {
	Bug       int
	Component string
	CVE       string
	Scope     string // "all" or a release number
}

// Sync replaces the stored trackers with the open ones of every component
// in fedora_components.
func (s *TrackerSource) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	components, err := s.components(ctx)
	if err != nil {
		return datasync.Result{}, err
	}
	var batches [][]string
	for c := range slices.Chunk(components, trackerBatch) {
		batches = append(batches, c)
	}
	found, err := s.fetchAll(ctx, p, batches)
	if err != nil {
		return datasync.Result{}, datasync.WithFix(err, "run vsec update again")
	}
	version := trackersVersion(found)
	previous, err := metaValue(ctx, s.db, trackersKey)
	if err != nil {
		return datasync.Result{}, err
	}
	if err := s.store(ctx, components, found, version); err != nil {
		return datasync.Result{}, err
	}
	bugs := map[int]bool{}
	for _, t := range found {
		bugs[t.Bug] = true
	}
	return datasync.Result{
		Text:     fmt.Sprintf("%s open · %s components", display.Count(len(bugs)), display.Count(len(components))),
		Fields:   []any{"open", len(bugs), "components", len(components)},
		Changed:  version != previous,
		DataTime: s.now().UTC(),
		Version:  version,
	}, nil
}

// components lists the components scans met within componentAge, on this
// machine or on the one a copied vulnerabilities.db came from. It adds this
// machine's to the list of vulnerabilities.db and forgets older ones there.
func (s *TrackerSource) components(ctx context.Context) ([]string, error) {
	cutoff := s.now().Add(-componentAge)
	met, err := s.st.FedoraComponents(ctx, cutoff)
	if err != nil {
		return nil, err
	}
	if err := s.merge(ctx, met, cutoff); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM fedora_components ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list Fedora components: %w", err)
	}
	defer closeRows(ctx, rows)
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("list Fedora components: %w", err)
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func (s *TrackerSource) merge(ctx context.Context, met map[string]string, cutoff time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Fedora component transaction: %w", err)
	}
	defer rollBack(tx)
	for name, seen := range met {
		if _, err := tx.ExecContext(ctx, `INSERT INTO fedora_components(name, seen) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET seen = max(seen, excluded.seen)`, name, seen); err != nil {
			return fmt.Errorf("add Fedora component %s: %w", name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fedora_components WHERE seen < ?`, cutoff.UTC().Format(time.DateOnly)); err != nil {
		return fmt.Errorf("forget old Fedora components: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Fedora components: %w", err)
	}
	return nil
}

func rollBack(tx *sql.Tx) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		slog.Debug("roll back Fedora tracker transaction", "error", err)
	}
}

// TrackersRead reports whether the trackers of st were read for every
// component that scans on this machine met. Those of a vulnerabilities.db
// copied from another machine may not be.
func TrackersRead(ctx context.Context, st *store.Store) (bool, error) {
	if err := Migrate(ctx, st.DataDB()); err != nil {
		return false, err
	}
	met, err := st.FedoraComponents(ctx, time.Now().Add(-componentAge))
	if err != nil {
		return false, err
	}
	for name := range met {
		var n int
		if err := st.DataDB().QueryRowContext(ctx, `SELECT count(*) FROM fedora_components WHERE name = ?`, name).Scan(&n); err != nil {
			return false, fmt.Errorf("find Fedora component %s: %w", name, err)
		}
		if n == 0 {
			return false, nil
		}
	}
	return true, nil
}

// fetchAll runs the searches of batches, trackerWorkers at a time.
func (s *TrackerSource) fetchAll(ctx context.Context, p datasync.Progress, batches [][]string) ([]tracker, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var out []tracker
	var errs []error
	done := 0
	p.Progress(0, len(batches), "searches")
	next := make(chan []string)
	var wg sync.WaitGroup
	for range min(trackerWorkers, len(batches)) {
		wg.Go(func() {
			for b := range next {
				ts, err := s.fetchBatch(ctx, b)
				mu.Lock()
				if err != nil {
					errs = append(errs, err)
					cancel()
				}
				out = append(out, ts...)
				done++
				p.Progress(done, len(batches), "searches")
				mu.Unlock()
			}
		})
	}
	for _, b := range batches {
		select {
		case next <- b:
		case <-ctx.Done():
		}
	}
	close(next)
	wg.Wait()
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// bugzillaBug is the part of a Bugzilla bug a tracker needs.
type bugzillaBug struct {
	ID        int      `json:"id"`
	Component []string `json:"component"`
	Summary   string   `json:"summary"`
}

// bugzillaPage is one page of a Bugzilla search.
type bugzillaPage struct {
	Bugs    []bugzillaBug `json:"bugs"`
	Total   int           `json:"total_matches"`
	Error   bool          `json:"error"`
	Message string        `json:"message"`
}

// fetchBatch reads every open tracker of components, a page at a time.
func (s *TrackerSource) fetchBatch(ctx context.Context, components []string) ([]tracker, error) {
	var out []tracker
	seen := map[int]bool{}
	for offset := 0; ; offset += trackerPage {
		page, err := s.fetchPage(ctx, components, offset)
		if err != nil {
			return nil, err
		}
		for _, b := range page.Bugs {
			if !seen[b.ID] {
				seen[b.ID] = true
				out = append(out, parseTracker(b)...)
			}
		}
		if len(page.Bugs) < trackerPage || offset+len(page.Bugs) >= page.Total {
			return out, nil
		}
	}
}

// fetchPage reads one page of the search for the open trackers of
// components, ordered by bug so that the pages do not overlap.
func (s *TrackerSource) fetchPage(ctx context.Context, components []string, offset int) (bugzillaPage, error) {
	q := url.Values{
		"product":        {"Fedora"},
		"keywords":       {"SecurityTracking"},
		"bug_status":     {"NEW", "ASSIGNED", "POST", "MODIFIED", "ON_QA", "ON_DEV"},
		"component":      components,
		"include_fields": {"id,component,summary"},
		"order":          {"bug_id"},
		"limit":          {strconv.Itoa(trackerPage)},
		"offset":         {strconv.Itoa(offset)},
	}
	target := s.base + "/rest/bug?" + q.Encode()
	var last error
	for attempt := range trackerTries {
		if attempt > 0 {
			if err := s.sleep(ctx, exponentialBackoff(attempt)); err != nil {
				return bugzillaPage{}, err
			}
		}
		page, retry, err := s.get(ctx, target)
		if err == nil || !retry {
			return page, err
		}
		last = err
		slog.Debug("retry Bugzilla search", "attempt", attempt+1, "error", err)
	}
	return bugzillaPage{}, last
}

// get reads one search page; retry is set for errors worth another try.
func (s *TrackerSource) get(ctx context.Context, target string) (page bugzillaPage, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return page, false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return page, ctx.Err() == nil, fmt.Errorf("search Bugzilla: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		if cerr := resp.Body.Close(); cerr != nil {
			slog.Debug("close Bugzilla response", "error", cerr)
		}
	}()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return page, true, fmt.Errorf("search Bugzilla: %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return page, true, fmt.Errorf("read Bugzilla's answer: %w", err)
	}
	if page.Error || resp.StatusCode != http.StatusOK {
		return page, false, fmt.Errorf("search Bugzilla: %s %s", resp.Status, page.Message)
	}
	return page, false, nil
}

// parseTracker reads the CVE ids and the releases a tracker's summary
// names. A tracker that names neither is not one vsec can use.
func parseTracker(b bugzillaBug) []tracker {
	ids := strings.Fields(strings.ReplaceAll(trackerIDs.FindString(b.Summary), ",", " "))
	scope := trackerScope.FindStringSubmatch(b.Summary)
	if len(ids) == 0 || scope == nil || len(b.Component) == 0 {
		return nil
	}
	var out []tracker
	for _, id := range ids {
		out = append(out, tracker{Bug: b.ID, Component: b.Component[0], CVE: id, Scope: scope[1]})
	}
	return out
}

// trackersVersion identifies a set of trackers.
func trackersVersion(ts []tracker) string {
	lines := make([]string, len(ts))
	for i, t := range ts {
		lines[i] = fmt.Sprintf("%d %s %s %s", t.Bug, t.Component, t.CVE, t.Scope)
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// store replaces the trackers of components with found.
func (s *TrackerSource) store(ctx context.Context, components []string, found []tracker, version string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tracker transaction: %w", err)
	}
	defer rollBack(tx)
	if _, err := tx.ExecContext(ctx, `DELETE FROM fedora_trackers`); err != nil {
		return fmt.Errorf("clear Fedora trackers: %w", err)
	}
	for _, t := range found {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fedora_trackers(bug, component, cve, scope) VALUES (?, ?, ?, ?)`,
			t.Bug, t.Component, t.CVE, t.Scope); err != nil {
			return fmt.Errorf("store Fedora tracker %d: %w", t.Bug, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fedora_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		trackersKey, version); err != nil {
		return fmt.Errorf("store Fedora tracker version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Fedora trackers of %d components: %w", len(components), err)
	}
	return nil
}

// metaValue reads a value of fedora_meta, "" when there is none.
func metaValue(ctx context.Context, db queryRower, key string) (string, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM fedora_meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s from fedora_meta: %w", key, err)
	}
	return v, nil
}
