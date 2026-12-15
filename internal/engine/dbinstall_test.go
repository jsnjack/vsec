package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anchore/grype/grype"
	v6 "github.com/anchore/grype/grype/db/v6"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/pkg"
	"github.com/wagoodman/go-progress"

	"github.com/jsnjack/vsec/internal/datasync"
)

// probeRecords are the records a complete test database holds: each probe's
// record, and a Fedora advisory for the probe that takes any.
func probeRecords() map[string]string {
	recs := map[string]string{}
	for _, p := range dbProbes {
		recs[p.provider] = p.name
		if p.name == "" {
			recs[p.provider] = "FEDORA-2026-0123456789"
		}
	}
	return recs
}

// writeTestDB writes a Grype database with one record per provider in
// records into dir, and a file named build that holds marker, so a test can
// tell databases apart after they are moved.
func writeTestDB(t *testing.T, dir, marker string, records map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	w, err := v6.NewWriter(v6.Config{DBDirPath: dir, CacheSizeKiB: 1024})
	if err != nil {
		t.Fatal(err)
	}
	for provider, name := range records {
		h := &v6.VulnerabilityHandle{Name: name, Status: v6.VulnerabilityActive, ProviderID: provider,
			Provider: &v6.Provider{ID: provider, Version: "1", Processor: "test"}, BlobValue: &v6.VulnerabilityBlob{ID: name}}
		if err := w.AddVulnerabilities(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "build"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
}

// buildOf returns the marker of the database in root, or "" when there is
// none.
func buildOf(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(modelDir(root), "build"))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// fakeListing is Anchore's listing and download: it offers a database that
// offer writes, or none when offer is nil.
type fakeListing struct {
	offer       func(dir string)
	downloadErr error
	started     chan struct{} // closed when a download starts, when set
	release     chan struct{} // a download waits for it to close, when set
	mu          sync.Mutex
	finished    bool // a download has returned
}

func (f *fakeListing) Latest() (*v6dist.LatestDocument, error) {
	return nil, errors.New("not used")
}

func (f *fakeListing) IsUpdateAvailable(*v6.Description) (*v6dist.Archive, error) {
	if f.offer == nil {
		return nil, nil
	}
	return &v6dist.Archive{Path: "vulnerability-db.tar.zst"}, nil
}

func (f *fakeListing) ResolveArchiveURL(a v6dist.Archive) (string, error) {
	return "https://grype.example/" + a.Path, nil
}

func (f *fakeListing) Download(_, dest string, prog *progress.Manual) (string, error) {
	defer prog.SetCompleted()
	defer func() {
		f.mu.Lock()
		f.finished = true
		f.mu.Unlock()
	}()
	if f.started != nil {
		close(f.started)
	}
	if f.release != nil {
		<-f.release
	}
	if f.downloadErr != nil {
		return "", f.downloadErr
	}
	dir, err := os.MkdirTemp(dest, "grype-db-download")
	if err != nil {
		return "", err
	}
	f.offer(dir)
	return dir, nil
}

type statusLog struct {
	mu    sync.Mutex
	lines []string
}

func (s *statusLog) Status(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, text)
}

func (s *statusLog) Progress(int, int, string) {}

func TestSyncStagesGrypeDB(t *testing.T) {
	without := func(provider string) map[string]string {
		recs := probeRecords()
		delete(recs, provider)
		return recs
	}
	otherNVD := probeRecords()
	otherNVD["nvd"] = "CVE-2020-0001"
	cases := []struct {
		name        string
		installed   bool              // a database "old" is installed, with "older" kept in previous/
		offer       map[string]string // the records of the offered database "new"; nil offers none
		downloadErr error
		leftovers   bool // a stopped update left its downloads
		locked      bool // another update holds the lock
		wantErr     string
		wantFix     string
		wantLive    string
		wantPrev    string
	}{
		{name: "first install", offer: probeRecords(), wantLive: "new"},
		{name: "a newer build replaces the installed one, which is kept", installed: true, offer: probeRecords(), wantLive: "new", wantPrev: "old"},
		{name: "no newer build", installed: true, wantLive: "old", wantPrev: "older"},
		{name: "a build without a provider is not installed", installed: true, offer: without("fedora"),
			wantErr: "lacks providers fedora", wantFix: "installed database is kept", wantLive: "old", wantPrev: "older"},
		{name: "a build without a probe record is not installed", installed: true, offer: otherNVD,
			wantErr: "no nvd record CVE-2021-44228", wantFix: "installed database is kept", wantLive: "old", wantPrev: "older"},
		{name: "a failed download keeps the installed database", installed: true, offer: probeRecords(), downloadErr: errors.New("connection reset"),
			wantErr: "connection reset", wantFix: "installed database is kept", wantLive: "old", wantPrev: "older"},
		{name: "a stopped update's downloads are removed", installed: true, leftovers: true, wantLive: "old", wantPrev: "older"},
		{name: "a second update fails at once", installed: true, offer: probeRecords(), locked: true,
			wantErr: "another vsec update", wantFix: "wait for it to finish", wantLive: "old", wantPrev: "older"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.installed {
				writeTestDB(t, modelDir(dir), "old", probeRecords())
				writeTestDB(t, modelDir(filepath.Join(dir, previousDir)), "older", probeRecords())
			}
			leftovers := []string{filepath.Join(dir, "grype-db-download1234"), filepath.Join(dir, stagingDir, "grype-db-download5678")}
			if c.leftovers {
				for _, l := range leftovers {
					writeTestDB(t, l, "partial", probeRecords())
				}
			}
			if c.locked {
				unlock, err := lockUpdate(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer unlock()
			}
			listing := &fakeListing{downloadErr: c.downloadErr}
			if c.offer != nil {
				listing.offer = func(d string) { writeTestDB(t, d, "new", c.offer) }
			}
			res, err := DBSource{Dir: dir, Version: "test"}.sync(context.Background(), &statusLog{}, listing)
			switch {
			case c.wantErr == "" && err != nil:
				t.Fatalf("sync: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Fatalf("sync = %v, want an error saying %q", err, c.wantErr)
			case c.wantErr != "" && !strings.Contains(datasync.FixOf(err), c.wantFix):
				t.Errorf("fix %q, want one saying %q", datasync.FixOf(err), c.wantFix)
			}
			if err == nil && res.Changed != (c.wantLive == "new") {
				t.Errorf("Changed = %v", res.Changed)
			}
			if got := buildOf(t, dir); got != c.wantLive {
				t.Errorf("installed database %q, want %q", got, c.wantLive)
			}
			if got := buildOf(t, filepath.Join(dir, previousDir)); got != c.wantPrev {
				t.Errorf("previous database %q, want %q", got, c.wantPrev)
			}
			if c.locked {
				return
			}
			for _, l := range append(leftovers, filepath.Join(dir, stagingDir)) {
				if _, err := os.Stat(l); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s is left: %v", l, err)
				}
			}
		})
	}
}

// An update stopped during a download returns only once the download has
// ended, so it never leaves Grype writing, and keeps the installed database.
func TestSyncWaitsForDownload(t *testing.T) {
	dir := t.TempDir()
	writeTestDB(t, modelDir(dir), "old", probeRecords())
	listing := &fakeListing{
		offer:   func(d string) { writeTestDB(t, d, "new", probeRecords()) },
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	status := &statusLog{}
	returned := make(chan error, 1)
	go func() {
		_, err := DBSource{Dir: dir, Version: "test"}.sync(ctx, status, listing)
		returned <- err
	}()
	<-listing.started
	cancel()
	select {
	case err := <-returned:
		t.Fatalf("sync returned during the download: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(listing.release)
	err := <-returned
	listing.mu.Lock()
	finished := listing.finished
	listing.mu.Unlock()
	if !finished {
		t.Error("sync returned before the download ended")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("sync = %v, want context.Canceled", err)
	}
	if got := buildOf(t, dir); got != "old" {
		t.Errorf("installed database %q, want old", got)
	}
	if _, err := os.Stat(filepath.Join(dir, stagingDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("staging directory is left: %v", err)
	}
}

// A staged database that cannot be moved in leaves the installed one in use.
func TestActivateRestores(t *testing.T) {
	dir := t.TempDir()
	writeTestDB(t, modelDir(dir), "old", probeRecords())
	if err := os.MkdirAll(filepath.Join(dir, stagingDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := activate(dir); err == nil {
		t.Fatal("activate without a staged database gave no error")
	}
	if got := buildOf(t, dir); got != "old" {
		t.Errorf("installed database %q, want old", got)
	}
}

// Every provider vsec requires is probed, so a build that has the provider
// but lost its records is not installed.
func TestProbesCoverRequiredProviders(t *testing.T) {
	for _, want := range RequiredProviders {
		if !slices.ContainsFunc(dbProbes, func(p struct{ provider, name string }) bool { return p.provider == want }) {
			t.Errorf("no probe for provider %s", want)
		}
	}
}

// A scan that updates the data first matches in the same process, after the
// update watched Grype's download on its event bus: matching must not
// publish to a bus the update left nil.
func TestMatchAfterWatchingDownload(t *testing.T) {
	stop := watchDownload(t.Context(), nopProgress{})
	stop()
	m := grype.VulnerabilityMatcher{}
	if _, _, err := m.FindMatchesContext(t.Context(), nil, pkg.Context{}); err != nil {
		t.Fatal(err)
	}
}

type nopProgress struct{}

func (nopProgress) Status(string)             {}
func (nopProgress) Progress(int, int, string) {}
