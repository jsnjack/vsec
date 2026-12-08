// Package engine is the only package that imports Grype, Syft and stereoscope.
// Their Go API is 0.x, so an upgrade should touch this package alone.
package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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

	"github.com/jsnjack/secscan/internal/datasync"
)

// RequiredProviders must be in every Grype database secscan installs.
var RequiredProviders = []string{"fedora", "github", "govulndb", "nvd"}

// MaxDBAge is the oldest Grype database build secscan accepts, Grype's own default.
const MaxDBAge = 5 * 24 * time.Hour

// DB is an open Grype database.
type DB struct {
	provider vulnerability.Provider
	built    time.Time
	schema   string
	dir      string
}

// DBDir returns where the Grype database lives under secscan's cache directory.
func DBDir(cacheDir string) string { return filepath.Join(cacheDir, "grype") }

func dbFile(dir string) string {
	return filepath.Join(dir, strconv.Itoa(v6.ModelVersion), v6.VulnerabilityDBFileName)
}

// OpenDB opens the installed Grype database without checking for updates. Grype's
// installer verified its checksum when `update` installed it.
func OpenDB(dir string) (*DB, error) {
	path := dbFile(dir)
	if _, err := os.Stat(path); err != nil {
		return nil, datasync.WithFix(fmt.Errorf("no Grype database at %s: %w", path, err), "run secscan update")
	}
	desc, err := v6.ReadDescription(path)
	if err != nil || desc == nil {
		return nil, datasync.WithFix(fmt.Errorf("read Grype database description: %w", errors.Join(err, errNoDescription(desc))), "run secscan update")
	}
	rdr, err := v6.NewReader(v6.Config{DBDirPath: filepath.Dir(path)})
	if err != nil {
		return nil, fmt.Errorf("open Grype database: %w", err)
	}
	return &DB{provider: v6.NewVulnerabilityProvider(rdr), built: desc.Built.Time, schema: desc.SchemaVersion.String(), dir: dir}, nil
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

// DBSource is the Grype database as a data source for `secscan update`.
type DBSource struct {
	Dir     string
	Version string // secscan version, sent as the user agent
}

// ID implements datasync.Source.
func (s DBSource) ID() string { return "grype-db" }

// Label implements datasync.Source.
func (s DBSource) Label() string { return "Grype database" }

// Sync checks Anchore's listing and installs a newer build when there is one.
// Grype's installer downloads into a temporary directory and replaces the
// installed database only after its checksum and schema checks pass.
func (s DBSource) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	id := clio.Identification{Name: "secscan", Version: s.Version}
	dist := v6dist.DefaultConfig()
	dist.ID = id
	dist.RequireUpdateCheck = true
	inst := v6inst.DefaultConfig(id)
	inst.DBRootDir = s.Dir
	inst.UpdateCheckMaxFrequency = 0
	client, err := v6dist.NewClient(dist)
	if err != nil {
		return datasync.Result{}, fmt.Errorf("create Grype database client: %w", err)
	}
	curator, err := v6inst.NewCurator(inst, client)
	if err != nil {
		return datasync.Result{}, fmt.Errorf("create Grype database installer: %w", err)
	}
	p.Status("checking Anchore's listing")
	stop := watchDownload(p)
	defer stop()
	type outcome struct {
		updated bool
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		updated, err := curator.Update()
		done <- outcome{updated, err}
	}()
	var out outcome
	select {
	case <-ctx.Done():
		return datasync.Result{}, ctx.Err()
	case out = <-done:
	}
	if out.err != nil {
		return datasync.Result{}, datasync.WithFix(fmt.Errorf("update Grype database: %w", out.err), "run secscan update again; the installed database is kept")
	}
	db, err := OpenDB(s.Dir)
	if err != nil {
		return datasync.Result{}, err
	}
	defer closeLogged(db)
	providers, err := db.Providers()
	if err != nil {
		return datasync.Result{}, err
	}
	if missing := missingProviders(providers); len(missing) > 0 {
		return datasync.Result{}, datasync.WithFix(fmt.Errorf("the Grype database lacks providers %s", strings.Join(missing, ", ")), "report this; secscan needs those providers")
	}
	version := db.schema
	if meta, err := v6.ReadImportMetadata(afero.NewOsFs(), filepath.Dir(dbFile(s.Dir))); err == nil && meta != nil {
		version = meta.Digest
	}
	text := "build " + db.built.UTC().Format("2006-01-02 15:04") + " · unchanged"
	if out.updated {
		text = "build " + db.built.UTC().Format("2006-01-02 15:04") + " · installed"
	}
	if age := time.Since(db.built); age > MaxDBAge {
		return datasync.Result{}, datasync.WithFix(fmt.Errorf("newest Grype database was built %s ago", age.Round(time.Hour)), "check https://grype.anchore.io/databases; Anchore has not published a build")
	}
	return datasync.Result{
		Text:     text,
		Fields:   []any{"build", db.built, "installed", out.updated},
		Changed:  out.updated,
		DataTime: db.built,
		Version:  version,
	}, nil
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
// Grype reports them on its event bus.
func watchDownload(p datasync.Progress) func() {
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
		grype.SetBus(nil)
	}
}
