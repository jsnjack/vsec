package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/govuln"
	"github.com/jsnjack/vsec/internal/releases"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/store"
)

// updateData refreshes every vulnerability data source in parallel, each on
// its own display line, and records a snapshot: vsec update, and the update a
// scan runs first when the data is old. The caller holds the update lock.
func updateData(ctx context.Context, env *scan.Env, d *display.Display) (datasync.Summary, error) {
	if err := fedora.Migrate(ctx, env.Store.DataDB()); err != nil {
		return datasync.Summary{}, err
	}
	pool := fedora.NewPool(fedora.DefaultURL, fedora.DefaultWorkers)
	d.SetStats(pool.Stats)
	defer d.SetStats(nil)
	fedoras, releasesErr := fedoraReleases(ctx, env.Store, pool, d)
	grype := &awaited{Source: engine.DBSource{Dir: engine.DBDir(env.CacheDir), Version: Version}, done: make(chan struct{})}
	sources := []datasync.Source{
		grype,
		govuln.NewMirror(filepath.Join(env.CacheDir, "govulndb"), govuln.DefaultBaseURL),
	}
	for _, r := range fedoras {
		sources = append(sources, fedora.NewSource(env.Store.DataDB(), pool, r))
	}
	sources = append(sources, fedora.NewTrackerSource(env.Store, fedora.BugzillaURL),
		releases.NewSource(env.Store.DataDB(), releases.DefaultURLs, func(ctx context.Context) ([]releases.Fix, error) {
			return grypeFixes(ctx, env, grype.done)
		}))
	sum, err := datasync.Run(ctx, env.Store, sources, d, Version)
	if releasesErr != nil {
		// No Fedora release was synced at all: count the release list as a failed source.
		sum.Sources++
		sum.Failed++
		err = errors.Join(err, releasesErr)
	}
	return sum, err
}

// awaited is a source that another one waits for.
type awaited struct {
	datasync.Source
	done chan struct{} // closed when Sync returns
}

// Sync runs the source.
func (a *awaited) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	defer close(a.done)
	return a.Source.Sync(ctx, p)
}

// grypeFixes lists the fixed versions the Grype database names, once this
// update has installed the newest: an advisory new today can name a
// pre-release.
func grypeFixes(ctx context.Context, env *scan.Env, updated <-chan struct{}) (fixes []releases.Fix, err error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-updated:
	}
	db, err := engine.OpenDB(engine.DBDir(env.CacheDir))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return db.Fixes()
}

// lockData takes the lock that lets one vsec at a time update the data,
// beside the store, waiting for one that holds it.
func lockData(ctx context.Context, waiting func()) (func(), error) {
	dir, err := store.DataDir()
	if err != nil {
		return nil, err
	}
	return store.Lock(ctx, filepath.Join(dir, store.UpdateLock), waiting)
}

// openData opens the newest vulnerability data for scan, diff, explain and
// rescan. When the data needs an update (scan.UpdateReason: none yet, or the
// last update more than max_age ago), it updates it first as vsec update does,
// so no match uses old data because nobody ran vsec update. When another vsec
// is updating, it waits for that update instead. A source that fails to
// update leaves the decision to scan.OpenData, which refuses data older than
// max_age.
func openData(ctx context.Context, env *scan.Env, d *display.Display) (*scan.Data, error) {
	if err := refreshData(ctx, env, d); err != nil {
		return nil, err
	}
	return scan.OpenData(ctx, env)
}

func refreshData(ctx context.Context, env *scan.Env, d *display.Display) error {
	maxAge := time.Duration(env.Config.MaxAge)
	why, err := updateReason(ctx, env.Store, maxAge)
	if err != nil || why == "" {
		return err
	}
	task := d.Task("data", "Vulnerability data")
	unlock, err := lockData(ctx, func() { task.Status("waiting for another vsec to finish updating it") })
	if err != nil {
		task.Fail(err, "")
		return err
	}
	defer unlock()
	// Another vsec may have updated the data while this one waited.
	if why, err = updateReason(ctx, env.Store, maxAge); err != nil || why == "" {
		if err != nil {
			task.Fail(err, "")
			return err
		}
		task.Done("updated by another vsec", "updated", "elsewhere")
		return nil
	}
	task.Status("updating: " + why)
	sum, err := updateData(ctx, env, d)
	fields := []any{"reason", why, "sources", sum.Sources, "changed", sum.Changed, "failed", sum.Failed, "warnings", sum.Warned}
	switch {
	case ctx.Err() != nil:
		task.Fail(ctx.Err(), "")
		return ctx.Err()
	case sum.Snapshot == nil && err != nil:
		task.Fail(err, "run vsec update", fields...)
		return err
	case err != nil:
		// The scan goes on if what failed is still recent enough, or is a
		// Fedora release, which each image of it warns about.
		task.Warn(fmt.Sprintf("update failed for %d of %d sources after %s", sum.Failed, sum.Sources, display.Duration(sum.Elapsed)),
			"run vsec update", fields...)
		return nil
	}
	task.Done(fmt.Sprintf("updated in %s · %d of %d sources changed", display.Duration(sum.Elapsed), sum.Changed, sum.Sources), fields...)
	return nil
}

// updateReason says why the data needs an update now; "" means it does not.
func updateReason(ctx context.Context, st *store.Store, maxAge time.Duration) (string, error) {
	snap, err := st.LatestSnapshot(ctx)
	if err != nil {
		return "", err
	}
	return scan.UpdateReason(snap, maxAge, time.Now()), nil
}
