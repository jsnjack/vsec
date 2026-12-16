package fedora

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
)

// overlap is how far before the last sync a daily sync starts, to catch updates
// Bodhi wrote late. vunnel's audit found date_pushed never earlier than
// date_modified, so edits are caught by the same query.
const overlap = 24 * time.Hour

const retryFix = "run vsec update again; the pages already fetched are kept"

// Source syncs one Fedora release's stable updates from Bodhi into the store,
// and the updates in testing that name a CVE.
type Source struct {
	db      *sql.DB
	pool    *Pool
	release int
	now     func() time.Time
}

// NewSource returns the data source for one Fedora release. All sources should share
// one pool, which bounds the requests to Bodhi.
func NewSource(db *sql.DB, pool *Pool, release int) datasync.Source {
	return &Source{db: db, pool: pool, release: release, now: time.Now}
}

// ID names the source in logs and the snapshot: fedora-44.
func (s *Source) ID() string { return "fedora-" + strconv.Itoa(s.release) }

// Label names the source on a terminal: Fedora 44.
func (s *Source) Label() string { return "Fedora " + strconv.Itoa(s.release) }

// Sync fetches the updates pushed since the last sync, or every stable update on
// the first sync, which is followed by one incremental pass for updates that moved
// between pages while it ran. It replaces the stored updates in testing.
func (s *Source) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	st, _, err := loadState(ctx, s.db, s.release)
	if err != nil {
		return datasync.Result{}, err
	}
	first := st.SyncedThrough.IsZero()
	testingBefore, err := testingVersion(ctx, s.db, s.release)
	if err != nil {
		return datasync.Result{}, err
	}
	// The updates in testing are fetched while the stable ones are: they take
	// 10 s, as long as a daily run, and nothing of one depends on the other.
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type fetched struct {
		updates []bodhiUpdate
		err     error
	}
	inTesting := make(chan fetched, 1)
	go func() {
		us, err := s.pool.fetchTesting(fctx, s.release)
		inTesting <- fetched{us, err}
	}()
	var stats pageStats
	if err := s.runPass(ctx, p, &stats); err != nil {
		return s.failed(ctx, err)
	}
	if first {
		if err := s.runPass(ctx, p, &stats); err != nil {
			return s.failed(ctx, err)
		}
	}
	p.Status("reading the updates in testing")
	got := <-inTesting
	if got.err != nil {
		return s.failed(ctx, got.err)
	}
	testing, err := s.storeTesting(ctx, got.updates)
	if err != nil {
		return s.failed(ctx, err)
	}
	p.Status("")
	testingAfter, err := testingVersion(ctx, s.db, s.release)
	if err != nil {
		return datasync.Result{}, err
	}
	version, newest, err := storeVersion(ctx, s.db, s.release)
	if err != nil {
		return datasync.Result{}, err
	}
	text := fmt.Sprintf("+%s updates · %s security · %s CVEs", display.Count(stats.Updates), display.Count(stats.Security), display.Count(len(stats.CVEs)))
	if stats.Updates == 0 {
		text = "no new updates"
	}
	if testing > 0 {
		text += " · " + display.Count(testing) + " with CVE fixes in testing"
	}
	return datasync.Result{
		Text:     text,
		Fields:   []any{"updates", stats.Updates, "security", stats.Security, "cves", len(stats.CVEs), "testing", testing},
		Changed:  stats.Updates > 0 || testingBefore != testingAfter,
		DataTime: newest,
		Version:  version,
	}, nil
}

// failed returns err with the version of the store after a run that failed: the
// pages it wrote before the failure changed the data.
func (s *Source) failed(ctx context.Context, err error) (datasync.Result, error) {
	err = datasync.WithFix(err, retryFix)
	if ctx.Err() != nil {
		return datasync.Result{}, err
	}
	version, newest, verr := storeVersion(ctx, s.db, s.release)
	if verr != nil {
		return datasync.Result{}, errors.Join(err, verr)
	}
	return datasync.Result{DataTime: newest, Version: version}, err
}

// A part is one Bodhi query of a sync run, read page by page.
type part struct {
	name  string    // its key in fedora_sync_done
	typ   string    // Bodhi's update type; empty for every type
	since time.Time // pushed_since; zero for all
	feed  bool      // read the RSS feed, for the aliases of updates that name a CVE
}

// pages returns the number of pages that total updates of the part fill.
func (pt part) pages(total int) int {
	rows := jsonRows
	if pt.feed {
		rows = feedRows
	}
	return (total + rows - 1) / rows
}

// otherTypes are Bodhi's update types besides security.
var otherTypes = []string{"bugfix", "enhancement", "newpackage", "unspecified"}

// partsOf returns the queries of a run. A daily run reads every update pushed since
// the last sync as JSON. A first sync reads a release's whole history, about
// 30,000 updates, and Bodhi's JSON API spends 0.12 s on each, while only 5% are
// security updates and most of the others are Rawhide builds from before the GA.
// So it reads as JSON the security updates and every update pushed since from;
// for the updates before from it reads the RSS feed, 20 times faster, and fetches
// as JSON only those whose notes name a CVE. Updates before from cannot match an
// image built from the release's repositories, but they record which CVEs Fedora
// fixed.
func partsOf(st syncState, from time.Time) []part {
	if !st.RunSince.IsZero() {
		return []part{{name: "all", since: st.RunSince}}
	}
	parts := []part{{name: "security", typ: "security"}}
	suffix := ""
	if !from.IsZero() {
		suffix = "-from-" + from.Format(time.DateOnly)
	}
	for _, typ := range otherTypes {
		parts = append(parts, part{name: typ + suffix, typ: typ, since: from})
	}
	if !from.IsZero() {
		parts = append(parts, part{name: "feed", feed: true})
	}
	return parts
}

// job is one request of a run: a page of a part, or a batch of updates the feed
// found, by alias.
type job struct {
	part    part
	page    int
	aliases []string
}

// counter is a run's progress in requests, shared by its workers.
type counter struct {
	mu          sync.Mutex
	done, total int
}

// runPass runs one sync, or resumes the one a cancelled update left. Every page is
// written in its own transaction as soon as it arrives; the sync date moves only
// when every page of the pass is in.
func (s *Source) runPass(ctx context.Context, p datasync.Progress, stats *pageStats) error {
	st, fetched, err := loadState(ctx, s.db, s.release)
	if err != nil {
		return err
	}
	if st.RunStarted.IsZero() {
		st.RunStarted = s.now().UTC().Truncate(time.Second)
		st.RunSince = time.Time{}
		if !st.SyncedThrough.IsZero() {
			st.RunSince = st.SyncedThrough.Add(-overlap)
		}
		fetched = fetchedPages{}
		if err := s.tx(ctx, func(tx *sql.Tx) error {
			if err := clearRun(ctx, tx, s.release); err != nil {
				return err
			}
			return saveState(ctx, tx, s.release, st)
		}); err != nil {
			return err
		}
	} else {
		slog.Debug("resume Fedora sync", "release", s.release, "started", st.RunStarted, "since", st.RunSince)
	}
	var from time.Time
	if st.RunSince.IsZero() {
		p.Status("reading release")
		if from, err = s.pool.fullFrom(ctx, s.release); err != nil {
			return err
		}
	}
	parts := partsOf(st, from)
	p.Status("counting updates")
	totals, err := s.totals(ctx, parts)
	if err != nil {
		return err
	}
	pages := map[string]int{}
	var jobs []job
	prog := &counter{}
	for i, pt := range parts {
		n := pt.pages(totals[i])
		pages[pt.name] = n
		// Bodhi lists the newest submissions first, so the pages of a resumed run
		// have shifted towards the end: keep only the pages read without a gap.
		first := 1
		for first <= n && fetched[pt.name][first] {
			first++
		}
		prog.done += first - 1
		prog.total += n
		for page := first; page <= n; page++ {
			jobs = append(jobs, job{part: pt, page: page})
		}
	}
	p.Status("")
	p.Progress(prog.done, prog.total, "pages")
	if err := s.runJobs(ctx, p, jobs, stats, prog); err != nil {
		return err
	}
	if err := s.readMissed(ctx, p, parts, pages, stats, prog); err != nil {
		return err
	}
	if !from.IsZero() {
		aliases, err := candidates(ctx, s.db, s.release)
		if err != nil {
			return err
		}
		var batches []job
		for chunk := range slices.Chunk(aliases, jsonRows) {
			batches = append(batches, job{aliases: chunk})
		}
		prog.total += len(batches)
		p.Progress(prog.done, prog.total, "pages")
		if err := s.runJobs(ctx, p, batches, stats, prog); err != nil {
			return err
		}
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := clearRun(ctx, tx, s.release); err != nil {
			return err
		}
		return saveState(ctx, tx, s.release, syncState{SyncedThrough: st.RunStarted})
	})
}

// maxRereads bounds how often a run reads the parts again that changed while it
// read them.
const maxRereads = 3

// readMissed reads again what updates pushed during the run moved out of the
// pages read. Bodhi lists the newest submissions first, so an update pushed while
// the pages are read moves every older one a place towards the end: the pages
// added at the end are read. Pages are read in parallel, so when one is read
// before the push and the page before it after the push, the update between them
// is on neither: a part whose pages listed fewer updates than Bodhi counts is
// read again whole. pages holds each part's page count and is updated.
func (s *Source) readMissed(ctx context.Context, p datasync.Progress, parts []part, pages map[string]int, stats *pageStats, prog *counter) error {
	for round := 0; ; round++ {
		totals, err := s.totals(ctx, parts)
		if err != nil {
			return err
		}
		seen, err := seenCounts(ctx, s.db, s.release)
		if err != nil {
			return err
		}
		var more []job
		var short []string
		for i, pt := range parts {
			n := pt.pages(totals[i])
			first := 0
			switch {
			case n > pages[pt.name]:
				first = max(pages[pt.name], 1)
			case seen[pt.name] < totals[i]:
				first = 1
				short = append(short, fmt.Sprintf("%s (%d of %d)", pt.name, seen[pt.name], totals[i]))
			default:
				continue
			}
			for page := first; page <= n; page++ {
				more = append(more, job{part: pt, page: page})
			}
			pages[pt.name] = n
		}
		if len(more) == 0 {
			return nil
		}
		if round == maxRereads {
			return fmt.Errorf("updates of Fedora %d kept moving between Bodhi's pages during %d readings; read fewer than Bodhi lists: %s",
				s.release, maxRereads+1, strings.Join(short, ", "))
		}
		if len(short) > 0 {
			slog.Debug("read Fedora parts again that missed updates", "release", s.release, "parts", short)
		}
		prog.total += len(more)
		if err := s.runJobs(ctx, p, more, stats, prog); err != nil {
			return err
		}
	}
}

// totals returns the number of updates of each part, asking Bodhi in parallel.
func (s *Source) totals(ctx context.Context, parts []part) ([]int, error) {
	counts := make([]int, len(parts))
	errs := make([]error, len(parts))
	var wg sync.WaitGroup
	for i, pt := range parts {
		wg.Go(func() {
			counts[i], errs[i] = s.pool.countUpdates(ctx, s.release, pt.typ, pt.since)
		})
	}
	wg.Wait()
	return counts, errors.Join(errs...)
}

// runJobs runs jobs in order with as many workers as the pool has slots; the shared
// pool bounds the requests of all Fedora sources together. After a job fails, no
// new job starts, but jobs in flight finish and are kept, so the next run has less
// to fetch.
func (s *Source) runJobs(ctx context.Context, p datasync.Progress, jobs []job, stats *pageStats, prog *counter) error {
	if len(jobs) == 0 {
		return nil
	}
	var stop atomic.Bool
	work := make(chan job)
	go func() {
		defer close(work)
		for _, j := range jobs {
			if stop.Load() {
				return
			}
			select {
			case work <- j:
			case <-ctx.Done():
				return
			}
		}
	}()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	for range min(cap(s.pool.slots), len(jobs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				if stop.Load() {
					continue
				}
				got, err := s.runJob(ctx, j)
				mu.Lock()
				if err != nil {
					errs = append(errs, err)
					stop.Store(true)
				} else {
					stats.add(got)
				}
				mu.Unlock()
				if err == nil {
					prog.mu.Lock()
					prog.done++
					p.Progress(prog.done, prog.total, "pages")
					prog.mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(errs) > 0 {
		return errs[0]
	}
	return nil
}

// runJob fetches one job and writes what it found, with the page marked read, in
// one transaction.
func (s *Source) runJob(ctx context.Context, j job) (pageStats, error) {
	var updates []bodhiUpdate
	var listed, found []string
	var err error
	switch {
	case j.aliases != nil:
		updates, err = s.pool.fetchAliases(ctx, j.aliases)
	case j.part.feed:
		listed, found, err = s.pool.fetchFeedPage(ctx, s.release, j.page)
	default:
		updates, err = s.pool.fetchPage(ctx, s.release, j.part.typ, j.page, j.part.since)
		for _, u := range updates {
			listed = append(listed, u.Alias)
		}
	}
	if err != nil {
		return pageStats{}, err
	}
	var got pageStats
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		if got, err = storeUpdates(ctx, tx, s.release, updates); err != nil {
			return err
		}
		for _, alias := range found {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fedora_sync_candidates(release, alias) VALUES (?, ?)`, s.release, alias); err != nil {
				return fmt.Errorf("record Fedora %d update %s: %w", s.release, alias, err)
			}
		}
		for _, alias := range j.aliases {
			if _, err := tx.ExecContext(ctx, `DELETE FROM fedora_sync_candidates WHERE release = ? AND alias = ?`, s.release, alias); err != nil {
				return fmt.Errorf("clear Fedora %d update %s: %w", s.release, alias, err)
			}
		}
		if j.aliases == nil {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fedora_sync_done(release, part, page) VALUES (?, ?, ?)`, s.release, j.part.name, j.page); err != nil {
				return fmt.Errorf("mark Fedora %d page %d of %s: %w", s.release, j.page, j.part.name, err)
			}
		}
		for _, alias := range listed {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fedora_sync_seen(release, part, alias) VALUES (?, ?, ?)`, s.release, j.part.name, alias); err != nil {
				return fmt.Errorf("record Fedora %d update %s of %s: %w", s.release, alias, j.part.name, err)
			}
		}
		return nil
	})
	return got, err
}

func (s *Source) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Fedora %d transaction: %w", s.release, err)
	}
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			slog.Debug("roll back Fedora transaction", "release", s.release, "error", rbErr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Fedora %d transaction: %w", s.release, err)
	}
	return nil
}
