// Package engine is the only package that imports Grype, Syft and stereoscope.
// Their Go API is 0.x, so an upgrade should touch this package alone.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	v6 "github.com/anchore/grype/grype/db/v6"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	v6inst "github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/event"
	"github.com/anchore/grype/grype/event/parsers"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/spf13/afero"
	"github.com/wagoodman/go-partybus"
	"github.com/wagoodman/go-progress"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/findings"
)

// RequiredProviders must be in every Grype database vsec installs.
var RequiredProviders = []string{"fedora", "github", "govulndb", "nvd"}

// MaxDBAge is the oldest Grype database build vsec accepts, Grype's own default.
const MaxDBAge = 5 * 24 * time.Hour

// DB is an open Grype database.
type DB struct {
	provider vulnerability.Provider
	reader   v6.Reader // the database the provider reads, without its cache
	built    time.Time
	schema   string
	dir      string

	unrangedMu sync.Mutex
	unranged   map[string][]findings.Record // software name → what Unranged found for it
}

// DBDir returns where the Grype database lives under vsec's cache directory.
func DBDir(cacheDir string) string { return filepath.Join(cacheDir, "grype") }

func dbFile(dir string) string { return filepath.Join(modelDir(dir), v6.VulnerabilityDBFileName) }

// OpenDB opens the installed Grype database without checking for updates. Grype's
// client verified its checksum and `update` checked its content (openChecked)
// before installing it.
func OpenDB(dir string) (*DB, error) {
	path := dbFile(dir)
	unlock, err := lockOpen(dir, syscall.LOCK_SH)
	switch {
	case err == nil:
		defer unlock()
	case !errors.Is(err, fs.ErrNotExist): // without the directory there is no database, which Stat reports
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		return nil, datasync.WithFix(fmt.Errorf("no Grype database at %s: %w", path, err), "run vsec update")
	}
	desc, err := v6.ReadDescription(path)
	if err != nil || desc == nil {
		return nil, datasync.WithFix(fmt.Errorf("read Grype database description: %w", errors.Join(err, errNoDescription(desc))), "run vsec update")
	}
	rdr, err := v6.NewReader(v6.Config{DBDirPath: filepath.Dir(path)})
	if err != nil {
		return nil, fmt.Errorf("open Grype database: %w", err)
	}
	return &DB{provider: v6.NewVulnerabilityProvider(newCachedReader(rdr)), reader: rdr, built: desc.Built.Time, schema: desc.SchemaVersion.String(), dir: dir}, nil
}

func errNoDescription(desc *v6.Description) error {
	if desc == nil {
		return errors.New("database has no description")
	}
	return nil
}

// Built returns when Anchore built the database.
func (d *DB) Built() time.Time { return d.built }

// Close closes the database.
func (d *DB) Close() error {
	if err := d.provider.Close(); err != nil {
		return fmt.Errorf("close Grype database: %w", err)
	}
	return nil
}

// Providers lists the data providers in the database.
func (d *DB) Providers() ([]string, error) {
	sp, ok := d.provider.(vulnerability.StoreMetadataProvider)
	if !ok {
		return nil, errors.New("the Grype database lists no providers")
	}
	prov, err := sp.DataProvenance()
	if err != nil {
		return nil, fmt.Errorf("read Grype database providers: %w", err)
	}
	var names []string
	for name := range prov {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// DBSource is the Grype database as a data source for `vsec update`.
type DBSource struct {
	Dir     string
	Version string // vsec version, sent as the user agent
}

// DBSourceID names the Grype database in logs and the snapshot.
const DBSourceID = "grype-db"

// ID implements datasync.Source.
func (s DBSource) ID() string { return DBSourceID }

// Label implements datasync.Source.
func (s DBSource) Label() string { return "Grype database" }

// Sync checks Anchore's listing and installs a newer build when there is one
// (installNewer): it is downloaded into a staging directory, checked there and
// only then swapped in, and the database it replaces is kept for rollback.
// When ctx ends during a download, Sync returns only after the download ends.
func (s DBSource) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	dist := v6dist.DefaultConfig()
	dist.ID = clio.Identification{Name: "vsec", Version: s.Version}
	dist.RequireUpdateCheck = true
	client, err := v6dist.NewClient(dist)
	if err != nil {
		return datasync.Result{}, fmt.Errorf("create Grype database client: %w", err)
	}
	return s.sync(ctx, p, client)
}

func (s DBSource) sync(ctx context.Context, p datasync.Progress, client v6dist.Client) (datasync.Result, error) {
	unlock, err := lockUpdate(s.Dir)
	if err != nil {
		return datasync.Result{}, err
	}
	defer unlock()
	if err := pruneDownloads(s.Dir); err != nil {
		return datasync.Result{}, err
	}
	inst := v6inst.DefaultConfig(clio.Identification{Name: "vsec", Version: s.Version})
	p.Status("checking Anchore's listing")
	stop := watchDownload(ctx, p)
	updated, err := waitFor(ctx, func() (bool, error) { return installNewer(ctx, s.Dir, client, inst) })
	stop()
	if err != nil {
		if ctx.Err() == nil && datasync.FixOf(err) == "" {
			err = datasync.WithFix(fmt.Errorf("update Grype database: %w", err), "run vsec update again; the installed database is kept")
		}
		return datasync.Result{}, err
	}
	db, err := openChecked(s.Dir)
	if err != nil {
		return datasync.Result{}, datasync.WithFix(err, "report this; vsec needs every provider it lists")
	}
	defer closeLogged(db)
	version := installedVersion(s.Dir, db.schema)
	text := "build " + db.built.UTC().Format("2006-01-02 15:04") + " · unchanged"
	if updated {
		text = "build " + db.built.UTC().Format("2006-01-02 15:04") + " · installed"
	}
	if age := time.Since(db.built); age > MaxDBAge {
		return datasync.Result{}, datasync.WithFix(fmt.Errorf("newest Grype database was built %s ago", age.Round(time.Hour)), "check https://grype.anchore.io/databases; Anchore has not published a build")
	}
	return datasync.Result{
		Text:     text,
		Fields:   []any{"build", db.built, "installed", updated},
		Changed:  updated,
		DataTime: db.built,
		Version:  version,
	}, nil
}

// installedVersion returns the checksum of the database installed in dir, or
// its schema version when Grype recorded none.
func installedVersion(dir, schema string) string {
	if meta, err := v6.ReadImportMetadata(afero.NewOsFs(), filepath.Dir(dbFile(dir))); err == nil && meta != nil {
		return meta.Digest
	}
	return schema
}

// InstalledVersion returns the version DBSource gives the database installed
// in dir, or "" when there is none that can be read.
func InstalledVersion(dir string) string {
	desc, err := v6.ReadDescription(dbFile(dir))
	if err != nil || desc == nil {
		slog.Debug("no readable Grype database", "dir", dir, "error", err)
		return ""
	}
	return installedVersion(dir, desc.SchemaVersion.String())
}

func missingProviders(have []string) []string {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	var missing []string
	for _, want := range RequiredProviders {
		if !set[want] {
			missing = append(missing, want)
		}
	}
	return missing
}

// watchDownload shows the stage and percentage of a Grype database download.
// Grype reports them on its event bus. When ctx ends, it says that the update
// stops once the download ends, and shows no more progress.
func watchDownload(ctx context.Context, p datasync.Progress) func() {
	bus := partybus.NewBus()
	sub := bus.Subscribe(event.UpdateVulnerabilityDatabase)
	grype.SetBus(bus)
	stop := make(chan struct{})
	go func() {
		var prog progress.StagedProgressable
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		events := sub.Events()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				p.Status("stopping once the download ends")
				return
			case e, ok := <-events:
				if !ok {
					events = nil
					continue
				}
				if sp, err := parsers.ParseUpdateVulnerabilityDatabase(e); err == nil {
					prog = sp
				}
			case <-ticker.C:
				if prog == nil {
					continue
				}
				stage := prog.Stage()
				if size := prog.Size(); size > 0 {
					stage = fmt.Sprintf("%s · %d%%", stage, prog.Current()*100/size)
				}
				if stage != "" {
					p.Status(stage)
				}
			}
		}
	}()
	return func() {
		close(stop)
		if err := sub.Unsubscribe(); err != nil {
			traceErr("unsubscribe from Grype events", err)
		}
		// Not SetBus(nil): Grype keeps it as a non-nil interface holding a
		// nil *Bus, and the next match publishes to it and panics.
		grype.SetBus(partybus.NewBus())
	}
}
