package fedora

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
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

// Source syncs one Fedora release's stable updates from Bodhi into the store.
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
// between pages while it ran.
func (s *Source) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	st, _, err := loadState(ctx, s.db, s.release)
	if err != nil {
		return datasync.Result{}, err
	}
	first := st.SyncedThrough.IsZero()
	var stats pageStats
	if err := s.runPass(ctx, p, &stats); err != nil {
		return s.failed(ctx, err)
	}
	if first {
		if err := s.runPass(ctx, p, &stats); err != nil {
			return s.failed(ctx, err)
		}
	}
	version, newest, err := storeVersion(ctx, s.db, s.release)
	if err != nil {
		return datasync.Result{}, err
	}
	text := fmt.Sprintf("+%s updates · %s security · %s CVEs", display.Count(stats.Updates), display.Count(stats.Security), display.Count(len(stats.CVEs)))
	if stats.Updates == 0 {
		text = "no new updates"
	}
	return datasync.Result{
		Text:     text,
		Fields:   []any{"updates", stats.Updates, "security", stats.Security, "cves", len(stats.CVEs)},
		Changed:  stats.Updates > 0,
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

func (pt part) rows() int {
	if pt.feed {
		return feedRows
	}
	return jsonRows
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
	counts, err := s.pageCounts(ctx, parts)
	if err != nil {
		return err
	}
	pages := map[string]int{}
	var jobs []job
	prog := &counter{}
	for i, pt := range parts {
		n := counts[i]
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
	// Updates pushed while the run read the pages moved older ones past the last
	// page counted: read the pages added since.
	for range 3 {
		counts, err := s.pageCounts(ctx, parts)
		if err != nil {
			return err
		}
		var more []job
		for i, pt := range parts {
			if n := counts[i]; n > pages[pt.name] {
				for page := max(pages[pt.name], 1); page <= n; page++ {
					more = append(more, job{part: pt, page: page})
				}
				pages[pt.name] = n
			}
		}
		if len(more) == 0 {
			break
		}
		prog.total += len(more)
		if err := s.runJobs(ctx, p, more, stats, prog); err != nil {
			return err
		}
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

// pageCounts returns the number of pages of each part, asking Bodhi in parallel.
func (s *Source) pageCounts(ctx context.Context, parts []part) ([]int, error) {
	counts := make([]int, len(parts))
	errs := make([]error, len(parts))
	var wg sync.WaitGroup
	for i, pt := range parts {
		wg.Go(func() {
			n, err := s.pool.countUpdates(ctx, s.release, pt.typ, pt.since)
			counts[i], errs[i] = (n+pt.rows()-1)/pt.rows(), err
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
	var found []string
	var err error
	switch {
	case j.aliases != nil:
		updates, err = s.pool.fetchAliases(ctx, j.aliases)
	case j.part.feed:
		found, err = s.pool.fetchFeedPage(ctx, s.release, j.page)
	default:
		updates, err = s.pool.fetchPage(ctx, s.release, j.part.typ, j.page, j.part.since)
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
