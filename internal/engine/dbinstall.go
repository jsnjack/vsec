package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	v6 "github.com/anchore/grype/grype/db/v6"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	v6inst "github.com/anchore/grype/grype/db/v6/installation"

	"github.com/jsnjack/vsec/internal/datasync"
)

// The Grype database directory (DBDir) holds:
//
//	6/            the installed database, which scans open
//	previous/6/   the database it replaced, kept until the next update installs one
//	staging/      a new database while it is downloaded and checked
//	update.lock   held by the update that installs a database
//	open.lock     held shared while a scan opens the database, and exclusively
//	              while an update puts another one in its place
const (
	stagingDir  = "staging"
	previousDir = "previous"
	updateLock  = "update.lock"
	openLock    = "open.lock"
)

// modelDir is where a Grype database of vsec's schema lives under root.
func modelDir(root string) string { return filepath.Join(root, strconv.Itoa(v6.ModelVersion)) }

// dbProbes are lookups every complete Grype database answers: a known record
// from each required provider by name, and any record from Fedora, whose
// advisories are dropped when a newer update supersedes them.
var dbProbes = []struct{ provider, name string }{
	{"fedora", ""},
	{"github", "GHSA-jfh8-c2jp-5v3q"},
	{"govulndb", "GO-2022-0969"},
	{"nvd", "CVE-2021-44228"},
}

// openChecked opens the Grype database in dir and checks it: Grype reads its
// schema, it holds every required provider, and every probe finds a record.
func openChecked(dir string) (*DB, error) {
	db, err := OpenDB(dir)
	if err != nil {
		return nil, err
	}
	if err := db.check(); err != nil {
		closeLogged(db)
		return nil, err
	}
	return db, nil
}

func (d *DB) check() error {
	providers, err := d.Providers()
	if err != nil {
		return err
	}
	if missing := missingProviders(providers); len(missing) > 0 {
		return fmt.Errorf("the Grype database lacks providers %s", strings.Join(missing, ", "))
	}
	for _, p := range dbProbes {
		what := p.provider + " record " + p.name
		if p.name == "" {
			what = "record from " + p.provider
		}
		recs, err := d.reader.GetVulnerabilities(&v6.VulnerabilitySpecifier{Name: p.name, Providers: []string{p.provider}}, &v6.GetVulnerabilityOptions{Limit: 1})
		if err != nil && !errors.Is(err, v6.ErrLimitReached) {
			return fmt.Errorf("look up %s in the Grype database: %w", what, err)
		}
		if len(recs) == 0 {
			return fmt.Errorf("the Grype database has no %s", what)
		}
	}
	return nil
}

// lockUpdate takes the lock that lets one update at a time install a Grype
// database in dir, and returns its release. A second update fails at once
// rather than wait for a download.
func lockUpdate(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create Grype database directory: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, updateLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open Grype database lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		closeLogged(f)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, datasync.WithFix(errors.New("another vsec update is installing the Grype database"), "wait for it to finish")
		}
		return nil, fmt.Errorf("lock Grype database directory: %w", err)
	}
	// Closing the file releases the lock.
	return func() { closeLogged(f) }, nil
}

// lockOpen takes dir's open.lock: shared to open the database, exclusively to
// put another one in its place. Between the two renames of activate no database
// is installed, and a scan starting then would fail. Both hold it for
// milliseconds, so it waits. An open database needs no lock: its files stay
// readable after they are moved or deleted.
func lockOpen(dir string, how int) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, openLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open Grype database lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		closeLogged(f)
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	return func() { closeLogged(f) }, nil
}

// pruneDownloads removes what an update that was stopped left in dir: its
// staging directory, and the download directories of Grype's own installer,
// which vsec used before it staged databases. The caller holds the update
// lock, so no download is running.
func pruneDownloads(dir string) error {
	stale, err := filepath.Glob(filepath.Join(dir, "grype-db-download*"))
	if err != nil {
		return fmt.Errorf("find unfinished Grype database downloads: %w", err)
	}
	for _, path := range append(stale, filepath.Join(dir, stagingDir)) {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove unfinished Grype database download: %w", err)
		}
	}
	return nil
}

// installNewer installs the newest Grype database when Anchore lists one newer
// than the installed one, and reports whether it did. The database is
// downloaded into staging/ and checked there; a failed download or check
// leaves the installed database in use.
func installNewer(ctx context.Context, dir string, client v6dist.Client, inst v6inst.Config) (bool, error) {
	staging := filepath.Join(dir, stagingDir)
	defer func() {
		if err := os.RemoveAll(staging); err != nil {
			slog.Warn("cannot remove the Grype database staging directory", "path", staging, "error", err)
		}
	}()
	current, err := v6.ReadDescription(dbFile(dir))
	if err != nil && !errors.Is(err, v6.ErrDBDoesNotExist) {
		slog.Warn("cannot read the installed Grype database; installing the newest", "error", err)
	}
	archive, err := client.IsUpdateAvailable(current)
	if err != nil {
		return false, fmt.Errorf("check Anchore's listing: %w", err)
	}
	if archive == nil || ctx.Err() != nil {
		return false, ctx.Err()
	}
	url, err := client.ResolveArchiveURL(*archive)
	if err != nil {
		return false, fmt.Errorf("resolve the Grype database URL: %w", err)
	}
	inst.DBRootDir = staging
	curator, err := v6inst.NewCurator(inst, client)
	if err != nil {
		return false, fmt.Errorf("create Grype database installer: %w", err)
	}
	if err := curator.Import(url); err != nil {
		return false, fmt.Errorf("download Grype database: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	db, err := openChecked(staging)
	if err != nil {
		return false, datasync.WithFix(fmt.Errorf("the new Grype database failed its check: %w", err),
			"the installed database is kept; run vsec update after Anchore's next build, and report this if it repeats")
	}
	closeLogged(db)
	if err := activate(dir); err != nil {
		return false, err
	}
	return true, nil
}

// activate replaces the installed Grype database with the staged one and keeps
// the installed one in previous/, replacing the one kept there. If the staged
// database cannot be moved in, the installed one is moved back.
func activate(dir string) error {
	live, staged := modelDir(dir), modelDir(filepath.Join(dir, stagingDir))
	prevRoot := filepath.Join(dir, previousDir)
	prev := modelDir(prevRoot)
	if err := os.RemoveAll(prevRoot); err != nil {
		return fmt.Errorf("remove the previous Grype database: %w", err)
	}
	if err := os.MkdirAll(prevRoot, 0o700); err != nil {
		return fmt.Errorf("create directory for the previous Grype database: %w", err)
	}
	unlock, err := lockOpen(dir, syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	kept := true
	if err := os.Rename(live, prev); errors.Is(err, fs.ErrNotExist) {
		kept = false
	} else if err != nil {
		return fmt.Errorf("keep the installed Grype database: %w", err)
	}
	if err := os.Rename(staged, live); err != nil {
		err = fmt.Errorf("install the new Grype database: %w", err)
		if kept {
			if rerr := os.Rename(prev, live); rerr != nil {
				return errors.Join(err, fmt.Errorf("restore the installed Grype database from %s: %w", prev, rerr))
			}
		}
		return err
	}
	return nil
}

// waitFor runs work, which cannot be interrupted, and returns what it returns.
// When ctx ends first, waitFor still waits for work to finish, so no download
// goes on writing after `update` returns, and then returns ctx's error unless
// work failed.
func waitFor(ctx context.Context, work func() (bool, error)) (bool, error) {
	type result struct {
		done bool
		err  error
	}
	results := make(chan result, 1)
	go func() {
		done, err := work()
		results <- result{done, err}
	}()
	var r result
	select {
	case r = <-results:
		return r.done, r.err
	case <-ctx.Done():
		r = <-results
	}
	if r.err != nil {
		return r.done, r.err
	}
	return r.done, ctx.Err()
}
