package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/govuln"
	"github.com/jsnjack/vsec/internal/store"

	"github.com/spf13/cobra"
)

func updateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "Refresh all vulnerability data, in parallel",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			ctx := c.Context()
			d := newDisplay()
			env, closeEnv, err := environment(ctx, d)
			if err != nil {
				return fail(d, "Update", err)
			}
			defer closeEnv()
			if err := fedora.Migrate(ctx, env.Store.DB()); err != nil {
				return fail(d, "Update", err)
			}
			pool := fedora.NewPool(fedora.DefaultURL, fedora.DefaultWorkers)
			d.SetStats(pool.Stats)
			releases, releasesErr := fedoraReleases(ctx, env.Store, pool, d)
			sources := []datasync.Source{
				engine.DBSource{Dir: engine.DBDir(env.CacheDir), Version: Version},
				govuln.NewMirror(filepath.Join(env.CacheDir, "govulndb"), govuln.DefaultBaseURL),
			}
			for _, r := range releases {
				sources = append(sources, fedora.NewSource(env.Store.DB(), pool, r))
			}
			sources = append(sources, fedora.NewTrackerSource(env.Store.DB(), fedora.BugzillaURL))
			sum, err := datasync.Run(ctx, env.Store, sources, d, Version)
			if releasesErr != nil {
				// No Fedora release was synced at all: count the release list as a failed source.
				sum.Sources++
				sum.Failed++
				err = errors.Join(err, releasesErr)
			}
			elapsed := display.Duration(sum.Elapsed)
			fields := []any{"sources", sum.Sources, "changed", sum.Changed, "failed", sum.Failed, "duration", elapsed}
			switch {
			case ctx.Err() != nil:
				finish(d, display.Cancelled, fmt.Sprintf("Update cancelled after %s; run vsec update again to resume", elapsed), append(fields, "error", "cancelled")...)
				return ErrReported
			case sum.Snapshot == nil && err != nil:
				return fail(d, "Update", err)
			case err != nil:
				finish(d, display.Failed, fmt.Sprintf("Update failed for %d of %d sources after %s · previous data kept", sum.Failed, sum.Sources, elapsed),
					append(fields, "snapshot", sum.Snapshot.Time)...)
				return ErrReported
			}
			finish(d, display.OK, fmt.Sprintf("Updated in %s · snapshot %s · %d of %d sources changed", elapsed, snapshotTime(sum.Snapshot), sum.Changed, sum.Sources),
				append(fields, "snapshot", sum.Snapshot.Time)...)
			return nil
		},
	}
}

// fedoraReleases returns the Fedora releases to sync: those Bodhi still supports
// (with Rawhide), the newest archived one, and every release a saved inventory
// or a scan met. Without Bodhi's list, the releases synced before are used; when
// there are none, it returns an error, because the update would sync no Fedora
// data at all.
func fedoraReleases(ctx context.Context, st *store.Store, pool *fedora.Pool, d *display.Display) ([]int, error) {
	task := d.Task("fedora-releases", "Fedora releases")
	set := map[int]bool{}
	wanted, err := st.WantedFedora(ctx)
	if err != nil {
		d.Warn(err.Error(), "")
	}
	for _, r := range wanted {
		set[r] = true
	}
	current, err := pool.SyncReleases(ctx)
	if err != nil {
		prev, perr := st.LatestSnapshot(ctx)
		if perr != nil {
			d.Warn(perr.Error(), "")
		}
		if prev != nil {
			for _, src := range prev.Sources {
				if n, ok := strings.CutPrefix(src.Name, "fedora-"); ok {
					if r, err := strconv.Atoi(n); err == nil {
						set[r] = true
					}
				}
			}
		}
		if len(set) == 0 {
			err = fmt.Errorf("no Fedora release to sync: Bodhi's release list failed and none was synced before: %w", err)
			task.Fail(err, "run vsec update again")
			return nil, err
		}
		task.Warn("Bodhi's release list failed; syncing the releases synced before: "+err.Error(), "run vsec update again")
		return sortedReleases(set), nil
	}
	for _, r := range current {
		set[r] = true
	}
	list := sortedReleases(set)
	names := make([]string, len(list))
	for i, r := range list {
		names[i] = strconv.Itoa(r)
	}
	task.Done(strings.Join(names, ", "), "releases", strings.Join(names, ","))
	return list, nil
}

func sortedReleases(set map[int]bool) []int {
	var out []int
	for r := range set {
		out = append(out, r)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}

func snapshotTime(s *store.Snapshot) string {
	if s == nil {
		return "none"
	}
	return s.Time.UTC().Format(time.DateOnly + " 15:04 UTC")
}
