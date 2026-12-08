package fedora

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jsnjack/secscan/internal/datasync"
	"github.com/jsnjack/secscan/internal/display"
)

// overlap is how far before the last sync a daily sync starts, to catch updates
// Bodhi wrote late. vunnel's audit found date_pushed never earlier than
// date_modified, so edits are caught by the same query.
const overlap = 24 * time.Hour

const retryFix = "run secscan update again; the pages already fetched are kept"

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
		return datasync.Result{}, datasync.WithFix(err, retryFix)
	}
	if first {
		if err := s.runPass(ctx, p, &stats); err != nil {
			return datasync.Result{}, datasync.WithFix(err, retryFix)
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

// runPass runs one sync, or resumes the one a cancelled update left. Every page is
// written in its own transaction as soon as it arrives; the sync date moves only
// when every page of the pass is in.
func (s *Source) runPass(ctx context.Context, p datasync.Progress, stats *pageStats) error {
	st, done, err := loadState(ctx, s.db, s.release)
	if err != nil {
		return err
	}
	if st.RunStarted.IsZero() {
		st.RunStarted = s.now().UTC().Truncate(time.Second)
		st.RunSince = time.Time{}
		if !st.SyncedThrough.IsZero() {
			st.RunSince = st.SyncedThrough.Add(-overlap)
		}
		st.RunPages = 0
		done = map[int]bool{}
		if err := s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM fedora_sync_pages WHERE release = ?`, s.release); err != nil {
				return fmt.Errorf("clear Fedora %d pages: %w", s.release, err)
			}
			return saveState(ctx, tx, s.release, st)
		}); err != nil {
			return err
		}
	} else {
		slog.Debug("resume Fedora sync", "release", s.release, "started", st.RunStarted, "pages", st.RunPages, "fetched", len(done))
	}
	if st.RunPages == 0 || !done[1] {
		p.Status("page 1")
		updates, pages, err := s.pool.fetchPage(ctx, s.release, 1, st.RunSince)
		if err != nil {
			return err
		}
		st.RunPages = max(pages, 1)
		if err := s.storePage(ctx, 1, updates, &st, stats); err != nil {
			return err
		}
		done[1] = true
	}
	var missing []int
	for page := 1; page <= st.RunPages; page++ {
		if !done[page] {
			missing = append(missing, page)
		}
	}
	p.Status("")
	fetched := st.RunPages - len(missing)
	p.Progress(fetched, st.RunPages, "pages")
	if err := s.fetchPages(ctx, p, missing, &st, stats, fetched); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM fedora_sync_pages WHERE release = ?`, s.release); err != nil {
			return fmt.Errorf("clear Fedora %d pages: %w", s.release, err)
		}
		return saveState(ctx, tx, s.release, syncState{SyncedThrough: st.RunStarted})
	})
}

// fetchPages fetches the missing pages with as many workers as the pool has slots;
// the shared pool bounds the requests of all Fedora sources together. After a page
// fails, no new page starts, but pages in flight finish and are kept, so the next
// run has less to fetch.
func (s *Source) fetchPages(ctx context.Context, p datasync.Progress, pages []int, st *syncState, stats *pageStats, fetched int) error {
	if len(pages) == 0 {
		return nil
	}
	var stop atomic.Bool
	work := make(chan int)
	go func() {
		defer close(work)
		for _, page := range pages {
			if stop.Load() {
				return
			}
			select {
			case work <- page:
			case <-ctx.Done():
				return
			}
		}
	}()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	for range min(cap(s.pool.slots), len(pages)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for page := range work {
				if stop.Load() {
					continue
				}
				updates, _, err := s.pool.fetchPage(ctx, s.release, page, st.RunSince)
				mu.Lock()
				if err == nil {
					err = s.storePage(ctx, page, updates, st, stats)
				}
				if err != nil {
					errs = append(errs, err)
					stop.Store(true)
				} else {
					fetched++
					p.Progress(fetched, st.RunPages, "pages")
				}
				mu.Unlock()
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

// storePage writes one page and marks it fetched in the same transaction.
func (s *Source) storePage(ctx context.Context, page int, updates []bodhiUpdate, st *syncState, stats *pageStats) error {
	var got pageStats
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		if got, err = storeUpdates(ctx, tx, s.release, updates); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO fedora_sync_pages(release, page) VALUES (?, ?)`, s.release, page); err != nil {
			return fmt.Errorf("mark Fedora %d page %d: %w", s.release, page, err)
		}
		return saveState(ctx, tx, s.release, *st)
	})
	if err != nil {
		return err
	}
	stats.add(got)
	return nil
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
