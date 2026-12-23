// Package govuln runs govulncheck in-process against a local mirror of the Go
// vulnerability database: binary extracts, binary and source scans, and the
// mirror itself as a data source for `vsec update`.
package govuln

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/diagnostics"
	"github.com/jsnjack/vsec/internal/display"
)

// DefaultBaseURL is the Go vulnerability database.
const DefaultBaseURL = "https://vuln.go.dev"

const (
	// currentFile names the database directory in use. It is replaced by rename,
	// so readers see the old or the new name, never a mix.
	currentFile = "current"
	dbPrefix    = "db-"
	// maxUnpacked guards against a corrupt or hostile archive; the database is
	// about 8 MB unpacked in December 2026.
	maxUnpacked = 512 << 20
	attempts    = 4
)

// Mirror keeps a local copy of the Go vulnerability database in a directory:
//
//	<dir>/current               name of the database directory in use
//	<dir>/db-<modified>/index/  db.json, modules.json, vulns.json
//	<dir>/db-<modified>/ID/     one OSV entry per vulnerability
//
// The previous database directory is kept until the next successful update.
type Mirror struct {
	dir     string
	baseURL string
	client  *http.Client
	// retryWait is the first backoff; tests shorten it.
	retryWait time.Duration
}

// NewMirror returns the mirror source for dir. An empty baseURL means
// DefaultBaseURL.
func NewMirror(dir, baseURL string) *Mirror {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Mirror{
		dir:       dir,
		baseURL:   strings.TrimRight(baseURL, "/"),
		client:    &http.Client{Timeout: 5 * time.Minute},
		retryWait: time.Second,
	}
}

// SourceID names the Go vulnerability database in logs and the snapshot.
const SourceID = "govulndb"

// ID names the source in logs and snapshots.
func (m *Mirror) ID() string { return SourceID }

// Label names the source on a terminal.
func (m *Mirror) Label() string { return "Go vulnerability db" }

// CurrentDB returns the directory of the database in use under dir, for
// govulncheck's -db file:// flag.
func CurrentDB(dir string) (string, error) {
	name, err := os.ReadFile(filepath.Join(dir, currentFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", datasync.WithFix(fmt.Errorf("no Go vulnerability database in %s", dir), "run vsec update")
	}
	if err != nil {
		return "", fmt.Errorf("read current Go vulnerability database: %w", err)
	}
	db := filepath.Join(dir, strings.TrimSpace(string(name)))
	if _, err := os.Stat(filepath.Join(db, "index", "db.json")); err != nil {
		return "", datasync.WithFix(fmt.Errorf("incomplete vulnerability database %s: %w", db, err), "run vsec update")
	}
	return db, nil
}

type dbInfo struct {
	Modified time.Time `json:"modified"`
}

type vulnEntry struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

// Sync downloads the database when the published one is newer than the local copy.
func (m *Mirror) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return datasync.Result{}, fmt.Errorf("create %s: %w", m.dir, err)
	}
	p.Status("checking")
	var remote dbInfo
	if err := m.getJSON(ctx, "/index/db.json", &remote); err != nil {
		return datasync.Result{}, err
	}
	var old *dbInfo
	if cur, err := CurrentDB(m.dir); err == nil {
		var info dbInfo
		if err := readJSON(filepath.Join(cur, "index", "db.json"), &info); err != nil {
			slog.Warn("read installed Go vulnerability database", "error", err)
		} else {
			old = &info
		}
	}
	var since time.Time
	if old != nil {
		since = old.Modified
	}
	if old != nil && !remote.Modified.After(old.Modified) {
		if remote.Modified.Before(old.Modified) {
			warnOlder("index/db.json", remote.Modified, old.Modified)
		}
		return result(old.Modified, 0, false, false), nil
	}
	p.Status("downloading")
	archive, err := m.download(ctx, p)
	if err != nil {
		return datasync.Result{}, err
	}
	defer removeFile(archive)
	p.Status("unpacking")
	installed, info, err := m.install(archive, since)
	var older *olderError
	if errors.As(err, &older) {
		warnOlder("vulndb.zip", older.got, since)
		return result(since, 0, false, false), nil
	}
	if err != nil {
		return datasync.Result{}, err
	}
	changed, err := countModified(filepath.Join(installed, "index", "vulns.json"), since)
	if err != nil {
		return datasync.Result{}, err
	}
	return result(info.Modified, changed, true, old == nil), nil
}

func result(modified time.Time, entries int, changed, first bool) datasync.Result {
	text := "unchanged"
	switch {
	case first:
		text = display.Count(entries) + " entries"
	case changed:
		text = "+" + display.Count(entries) + " entries"
	}
	return datasync.Result{
		Text:     text,
		Fields:   []any{"entries", entries, "modified", modified},
		Changed:  changed,
		DataTime: modified,
		Version:  versionOf(modified),
	}
}

func versionOf(modified time.Time) string { return modified.UTC().Format(time.RFC3339) }

// InstalledVersion returns the version Mirror gives the database installed in
// dir, or "" when there is none that can be read.
func InstalledVersion(dir string) string {
	db, err := CurrentDB(dir)
	if err == nil {
		var info dbInfo
		if err = readJSON(filepath.Join(db, "index", "db.json"), &info); err == nil {
			return versionOf(info.Modified)
		}
	}
	slog.Debug("no readable Go vulnerability database", "dir", dir, "error", err)
	return ""
}

// download fetches vulndb.zip into a temporary file in the mirror directory.
func (m *Mirror) download(ctx context.Context, p datasync.Progress) (string, error) {
	var path string
	err := m.retry(ctx, "/vulndb.zip", func(resp *http.Response) error {
		f, err := os.CreateTemp(m.dir, "vulndb-*.zip.tmp")
		if err != nil {
			return fmt.Errorf("create download file: %w", err)
		}
		w := &progressWriter{w: f, total: resp.ContentLength, p: p}
		if _, err := io.Copy(w, resp.Body); err != nil {
			closeFile(f)
			removeFile(f.Name())
			return fmt.Errorf("download vulndb.zip: %w", err)
		}
		if err := f.Close(); err != nil {
			removeFile(f.Name())
			return fmt.Errorf("write vulndb.zip: %w", err)
		}
		path = f.Name()
		return nil
	})
	return path, err
}

// warnOlder says that the published database is older than the installed one,
// as a CDN that serves a stale copy can make it, and that vsec keeps the
// installed one.
func warnOlder(file string, published, installed time.Time) {
	slog.Warn("the published Go vulnerability database is older than the installed one; keeping the installed one",
		"file", file, "published", published, "installed", installed)
}

// olderError is a downloaded database older than the installed one.
type olderError struct{ got time.Time }

func (e *olderError) Error() string {
	return "vulndb.zip is from " + e.got.UTC().Format(time.RFC3339) + ", older than the installed database"
}

// install unpacks archive into a new database directory, checks it and makes it
// current. A failed check, or a database older than notBefore, leaves the
// current database in place.
func (m *Mirror) install(archive string, notBefore time.Time) (string, dbInfo, error) {
	tmp, err := os.MkdirTemp(m.dir, "unpack-*.tmp")
	if err != nil {
		return "", dbInfo{}, fmt.Errorf("create unpack directory: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			if err := os.RemoveAll(tmp); err != nil {
				slog.Log(context.Background(), diagnostics.TraceLevel, "remove unpack directory", "error", err)
			}
		}
	}()
	if err := unzip(archive, tmp); err != nil {
		return "", dbInfo{}, err
	}
	info, err := validate(tmp)
	if err != nil {
		return "", dbInfo{}, err
	}
	if info.Modified.Before(notBefore) {
		return "", dbInfo{}, &olderError{got: info.Modified}
	}
	name := dbPrefix + info.Modified.UTC().Format("20060102T150405Z")
	final := filepath.Join(m.dir, name)
	previous, err := os.ReadFile(filepath.Join(m.dir, currentFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", dbInfo{}, fmt.Errorf("read current Go vulnerability database: %w", err)
	}
	if strings.TrimSpace(string(previous)) == name {
		if _, err := validate(final); err == nil {
			// The same build again: index/db.json moved on before the archive did.
			return final, info, nil
		}
	}
	if err := os.RemoveAll(final); err != nil {
		return "", dbInfo{}, fmt.Errorf("remove stale %s: %w", final, err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return "", dbInfo{}, fmt.Errorf("move database into place: %w", err)
	}
	keep = true
	if err := m.setCurrent(name); err != nil {
		return "", dbInfo{}, err
	}
	m.prune(name, strings.TrimSpace(string(previous)))
	return final, info, nil
}

func (m *Mirror) setCurrent(name string) error {
	tmp := filepath.Join(m.dir, currentFile+".tmp")
	if err := os.WriteFile(tmp, []byte(name+"\n"), 0o644); err != nil {
		return fmt.Errorf("write current database pointer: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(m.dir, currentFile)); err != nil {
		return fmt.Errorf("switch current database: %w", err)
	}
	return nil
}

// prune removes database directories other than the current and the previous one.
func (m *Mirror) prune(current, previous string) {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		slog.Warn("list Go vulnerability databases", "error", err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !strings.HasPrefix(name, dbPrefix) || name == current || name == previous {
			continue
		}
		if err := os.RemoveAll(filepath.Join(m.dir, name)); err != nil {
			slog.Warn("remove old Go vulnerability database", "dir", name, "error", err)
		}
	}
}

// validate checks the three index files and returns the database time.
func validate(dir string) (dbInfo, error) {
	var info dbInfo
	if err := readJSON(filepath.Join(dir, "index", "db.json"), &info); err != nil {
		return dbInfo{}, err
	}
	if info.Modified.IsZero() {
		return dbInfo{}, errors.New("vulnerability database index/db.json has no modified time")
	}
	var modules []json.RawMessage
	if err := readJSON(filepath.Join(dir, "index", "modules.json"), &modules); err != nil {
		return dbInfo{}, err
	}
	var vulns []vulnEntry
	if err := readJSON(filepath.Join(dir, "index", "vulns.json"), &vulns); err != nil {
		return dbInfo{}, err
	}
	if len(modules) == 0 || len(vulns) == 0 {
		return dbInfo{}, fmt.Errorf("vulnerability database is empty: %d modules, %d entries", len(modules), len(vulns))
	}
	return info, nil
}

func countModified(vulnsPath string, since time.Time) (int, error) {
	var vulns []vulnEntry
	if err := readJSON(vulnsPath, &vulns); err != nil {
		return 0, err
	}
	n := 0
	for _, v := range vulns {
		if v.Modified.After(since) {
			n++
		}
	}
	return n, nil
}

// unzip extracts archive into dir, refusing paths that leave dir and archives
// that unpack to more than maxUnpacked bytes.
func unzip(archive, dir string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return fmt.Errorf("open vulndb.zip: %w", err)
	}
	defer func() {
		if err := r.Close(); err != nil {
			slog.Log(context.Background(), diagnostics.TraceLevel, "close vulndb.zip", "error", err)
		}
	}()
	var total int64
	for _, f := range r.File {
		name := filepath.FromSlash(f.Name)
		if !filepath.IsLocal(name) {
			return fmt.Errorf("vulndb.zip: unsafe path %q", f.Name)
		}
		target := filepath.Join(dir, name)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("create %s: %w", target, err)
			}
			continue
		}
		n, err := extractFile(f, target, maxUnpacked-total)
		if err != nil {
			return err
		}
		total += n
	}
	return nil
}

func extractFile(f *zip.File, target string, room int64) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return 0, fmt.Errorf("create %s: %w", filepath.Dir(target), err)
	}
	rc, err := f.Open()
	if err != nil {
		return 0, fmt.Errorf("vulndb.zip: open %s: %w", f.Name, err)
	}
	defer func() {
		if err := rc.Close(); err != nil {
			slog.Log(context.Background(), diagnostics.TraceLevel, "close zip entry", "name", f.Name, "error", err)
		}
	}()
	out, err := os.Create(target)
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", target, err)
	}
	n, err := io.Copy(out, io.LimitReader(rc, room+1))
	if closeErr := out.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return n, fmt.Errorf("vulndb.zip: extract %s: %w", f.Name, err)
	}
	if n > room {
		return n, fmt.Errorf("vulndb.zip unpacks to more than %d MB", maxUnpacked>>20)
	}
	return n, nil
}

func (m *Mirror) getJSON(ctx context.Context, path string, v any) error {
	return m.retry(ctx, path, func(resp *http.Response) error {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			return fmt.Errorf("decode %s: %w", path, err)
		}
		return nil
	})
}

// retry GETs path and hands a 200 response to read. Connection errors, 429 and
// 5xx answers are retried with exponential backoff, honouring Retry-After.
func (m *Mirror) retry(ctx context.Context, path string, read func(*http.Response) error) error {
	url := m.baseURL + path
	wait := m.retryWait
	var last error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			wait *= 2
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return fmt.Errorf("build request for %s: %w", url, err)
		}
		slog.Log(ctx, diagnostics.TraceLevel, "GET", "url", url, "attempt", attempt)
		resp, err := m.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			last = fmt.Errorf("GET %s: %w", url, err)
			continue
		}
		err = func() error {
			defer closeBody(resp)
			switch {
			case resp.StatusCode == http.StatusOK:
				return read(resp)
			case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
				if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
					wait = time.Duration(s) * time.Second
				}
				return retryable{fmt.Errorf("GET %s: %s", url, resp.Status)}
			default:
				return fmt.Errorf("GET %s: %s", url, resp.Status)
			}
		}()
		var r retryable
		if errors.As(err, &r) {
			last = r.err
			continue
		}
		return err
	}
	return fmt.Errorf("%w (after %d attempts)", last, attempts)
}

type retryable struct{ err error }

func (r retryable) Error() string { return r.err.Error() }

type progressWriter struct {
	w     io.Writer
	done  int64
	total int64
	p     datasync.Progress
}

func (w *progressWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	w.done += int64(n)
	if w.total > 0 {
		w.p.Progress(int(w.done>>10), int(w.total>>10), "KB")
	}
	return n, err
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

func closeBody(resp *http.Response) {
	if err := resp.Body.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close response body", "error", err)
	}
}

func closeFile(f *os.File) {
	if err := f.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close file", "path", f.Name(), "error", err)
	}
}

func removeFile(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Log(context.Background(), diagnostics.TraceLevel, "remove file", "path", path, "error", err)
	}
}
