package releases

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/diagnostics"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
)

const (
	workers  = 8
	attempts = 3
	// outageAfter is how many packages in a row an index may leave unanswered,
	// each after its attempts, before the rest are not asked: an index that is
	// down would otherwise hold up vsec update for minutes.
	outageAfter = 5
	// maxBody bounds one answer; npm's for a package with thousands of
	// canary versions is a few megabytes.
	maxBody = 64 << 20
	// waitingAge is how long the answer for a package without a stable fix
	// is kept before it is asked again, and settledAge for any other: a
	// published version stays, but one can be withdrawn.
	waitingAge = 20 * time.Hour
	settledAge = 30 * 24 * time.Hour
)

// SourceID names the source in logs and the snapshot.
const SourceID = "package-releases"

// Fix is a package with the versions its advisories name as fixes.
type Fix struct {
	Ecosystem string
	Package   string
	Versions  []string
}

// URLs are the addresses of the package indexes.
type URLs struct{ NPM, PyPI, GoProxy string }

// DefaultURLs are the public indexes.
var DefaultURLs = URLs{NPM: "https://registry.npmjs.org", PyPI: "https://pypi.org", GoProxy: "https://proxy.golang.org"}

// Source is the stable versions of every package with an advisory whose fix is
// a pre-release, as a data source of vsec update. It asks about all of them,
// not only those a scan met, so no request tells an index what a product uses.
type Source struct {
	db        *sql.DB
	fixes     func(context.Context) ([]Fix, error)
	urls      URLs
	client    *http.Client
	now       func() time.Time
	retryWait time.Duration
}

// NewSource returns the source. fixes gives the packages with the versions
// their advisories name as fixes.
func NewSource(db *sql.DB, urls URLs, fixes func(context.Context) ([]Fix, error)) *Source {
	return &Source{db: db, fixes: fixes, urls: urls, client: &http.Client{Timeout: 30 * time.Second}, now: time.Now, retryWait: time.Second}
}

// ID implements datasync.Source.
func (s *Source) ID() string { return SourceID }

// Label implements datasync.Source.
func (s *Source) Label() string { return "Package releases" }

type key struct{ ecosystem, name string }

type stored struct {
	stable  []string
	checked time.Time
}

// Optional implements datasync.Optional: the versions only choose which fix to
// name, and matching keeps the advisory's own without them.
func (s *Source) Optional() {}

// Sync asks the indexes about the packages that are new, those without a
// stable fix since waitingAge, and the others since settledAge. Each answer is
// stored as it arrives, so a run that fails or is cancelled is resumed.
func (s *Source) Sync(ctx context.Context, p datasync.Progress) (datasync.Result, error) {
	p.Status("reading the advisories")
	fixes, err := s.fixes(ctx)
	if err != nil {
		return datasync.Result{}, err
	}
	wanted := preReleases(fixes)
	have, err := s.stored(ctx)
	if err != nil {
		return datasync.Result{}, err
	}
	before := digest(have)
	var due []key
	for k, pre := range wanted {
		if s.due(have, k, pre) {
			due = append(due, k)
		}
	}
	slices.SortFunc(due, func(a, b key) int { return strings.Compare(a.ecosystem+" "+a.name, b.ecosystem+" "+b.name) })
	askErr := s.askAll(ctx, p, due)
	if have, err = s.stored(ctx); err != nil {
		return datasync.Result{}, errors.Join(askErr, err)
	}
	waiting := 0
	for k, pre := range wanted {
		if !settled(k.ecosystem, have[k].stable, pre) {
			waiting++
		}
	}
	version := digest(have)
	res := datasync.Result{
		Text:     fmt.Sprintf("%s · %s asked · %s without a stable fix", display.Plural(len(wanted), "packages"), display.Count(len(due)), display.Count(waiting)),
		Fields:   []any{"packages", len(wanted), "asked", len(due), "no_stable_fix", waiting},
		Changed:  version != before,
		DataTime: s.now().UTC(),
		Version:  version,
	}
	if askErr != nil {
		return res, datasync.WithFix(askErr, "run vsec update again; the answers already read are kept")
	}
	return res, nil
}

// preReleases gives the packages of the indexes vsec asks with the
// pre-releases their advisories name as fixes.
func preReleases(fixes []Fix) map[key][]string {
	out := map[key][]string{}
	for _, f := range fixes {
		if !slices.Contains(Ecosystems, f.Ecosystem) {
			continue
		}
		k := key{f.Ecosystem, normalName(f.Ecosystem, f.Package)}
		for _, v := range f.Versions {
			if IsPreRelease(f.Ecosystem, v) && !slices.Contains(out[k], v) {
				out[k] = append(out[k], v)
			}
		}
	}
	return out
}

// settled reports whether a stable version follows each of the pre-releases.
func settled(ecosystem string, stable, pre []string) bool {
	return !slices.ContainsFunc(pre, func(v string) bool { return len(From(ecosystem, stable, v)) == 0 })
}

func (s *Source) due(have map[key]stored, k key, pre []string) bool {
	h, ok := have[k]
	if !ok {
		return true
	}
	maxAge := settledAge
	if !settled(k.ecosystem, h.stable, pre) {
		maxAge = waitingAge
	}
	return s.now().Sub(h.checked) > maxAge
}

// errOutage marks a package that was not asked about, because its index left
// outageAfter others in a row unanswered.
var errOutage = errors.New("not asked: the index does not answer")

// unanswered marks an error of an index that cannot be reached or is
// overloaded, unlike one that refuses a single package.
type unanswered struct{ error }

func (u unanswered) Unwrap() error { return u.error }

// askAll asks about the packages, several at a time. A package that could not
// be read fails the source and keeps its stored versions; the others are asked
// all the same, until their index stops answering.
func (s *Source) askAll(ctx context.Context, p datasync.Progress, due []key) error {
	jobs := make(chan key)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var first error
	failed, done := 0, 0
	silent := map[string]int{} // ecosystem → packages its index left unanswered in a row
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range jobs {
				mu.Lock()
				down := silent[k.ecosystem] >= outageAfter
				mu.Unlock()
				var stable []string
				err := errOutage
				if !down {
					stable, err = s.ask(ctx, k)
				}
				noAnswer := errors.As(err, new(unanswered))
				if err == nil {
					err = s.save(ctx, k, stable)
				}
				mu.Lock()
				done++
				switch {
				case noAnswer:
					silent[k.ecosystem]++
				case !down:
					silent[k.ecosystem] = 0
				}
				if err != nil {
					failed++
					if first == nil {
						first = err
					}
				}
				p.Progress(done, len(due), "packages")
				mu.Unlock()
			}
		}()
	}
	for _, k := range due {
		if ctx.Err() != nil {
			break
		}
		jobs <- k
	}
	close(jobs)
	wg.Wait()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case failed > 1:
		return fmt.Errorf("%d of %d packages could not be read, first: %w", failed, len(due), first)
	}
	return first
}

// ask returns the stable versions of a package that its index offers now;
// none when the index does not have the package.
func (s *Source) ask(ctx context.Context, k key) ([]string, error) {
	var versions []string
	var address, accept string
	var read func(io.Reader) error
	switch k.ecosystem {
	case inventory.NPM:
		address = s.urls.NPM + "/" + strings.ReplaceAll(url.PathEscape(k.name), "%40", "@")
		accept = "application/vnd.npm.install-v1+json"
		read = func(r io.Reader) error {
			var doc struct {
				Versions map[string]struct{} `json:"versions"`
			}
			if err := json.NewDecoder(r).Decode(&doc); err != nil {
				return err
			}
			for v := range doc.Versions {
				versions = append(versions, v)
			}
			return nil
		}
	case inventory.Python:
		address, accept = s.urls.PyPI+"/pypi/"+url.PathEscape(k.name)+"/json", "application/json"
		read = func(r io.Reader) error {
			var doc struct {
				Releases map[string][]struct {
					Yanked bool `json:"yanked"`
				} `json:"releases"`
			}
			if err := json.NewDecoder(r).Decode(&doc); err != nil {
				return err
			}
			for v, files := range doc.Releases {
				// pip installs neither a release without files nor a yanked one.
				for _, f := range files {
					if !f.Yanked {
						versions = append(versions, v)
						break
					}
				}
			}
			return nil
		}
	case inventory.Go:
		escaped, err := module.EscapePath(k.name)
		if err != nil {
			return nil, nil // not a module path: the proxy cannot have it
		}
		address, accept = s.urls.GoProxy+"/"+escaped+"/@v/list", "text/plain"
		read = func(r io.Reader) error {
			lines := bufio.NewScanner(r)
			for lines.Scan() {
				if v := strings.TrimSpace(lines.Text()); v != "" {
					versions = append(versions, v)
				}
			}
			return lines.Err()
		}
	default:
		return nil, fmt.Errorf("no package index for %s", k.ecosystem)
	}
	if err := s.get(ctx, address, accept, func(r io.Reader) error { versions = nil; return read(r) }); err != nil {
		return nil, err
	}
	stable := slices.DeleteFunc(versions, func(v string) bool {
		_, readable := Compare(k.ecosystem, v, v)
		return !readable || IsPreRelease(k.ecosystem, v)
	})
	slices.SortFunc(stable, func(a, b string) int {
		if order, _ := Compare(k.ecosystem, a, b); order != 0 {
			return order
		}
		return strings.Compare(a, b)
	})
	return stable, nil
}

// get reads address with read. Connection errors, 408, 429 and 5xx answers are
// tried again. Only 404 and 410 mean that the index does not have the package,
// and read is then not called; any other answer is an error, because it says
// nothing about the versions there are.
func (s *Source) get(ctx context.Context, address, accept string, read func(io.Reader) error) error {
	wait := s.retryWait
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
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return fmt.Errorf("build request for %s: %w", address, err)
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", "vsec")
		slog.Log(ctx, diagnostics.TraceLevel, "GET", "url", address, "attempt", attempt)
		resp, err := s.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			last = unanswered{fmt.Errorf("GET %s: %w", address, err)}
			continue
		}
		again := false
		err = nil
		switch {
		case resp.StatusCode == http.StatusOK:
			if err = read(io.LimitReader(resp.Body, maxBody)); err != nil {
				again, err = true, unanswered{fmt.Errorf("read %s: %w", address, err)}
			}
		case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			if n, convErr := strconv.Atoi(resp.Header.Get("Retry-After")); convErr == nil && n > 0 {
				wait = min(time.Duration(n)*time.Second, time.Minute)
			}
			again, err = true, unanswered{fmt.Errorf("GET %s: %s", address, resp.Status)}
		default:
			err = fmt.Errorf("GET %s: %s", address, resp.Status)
		}
		if closeErr := resp.Body.Close(); closeErr != nil {
			slog.Log(ctx, diagnostics.TraceLevel, "close response", "url", address, "error", closeErr)
		}
		if !again {
			return err
		}
		last = err
	}
	return last
}

func (s *Source) save(ctx context.Context, k key, stable []string) error {
	data, err := json.Marshal(append([]string{}, stable...))
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO package_releases(ecosystem, package, stable, checked_at) VALUES (?, ?, ?, ?)`,
		k.ecosystem, k.name, string(data), s.now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("store the releases of %s: %w", k.name, err)
	}
	return nil
}

func (s *Source) stored(ctx context.Context) (map[key]stored, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, package, stable, checked_at FROM package_releases`)
	if err != nil {
		return nil, fmt.Errorf("read package releases: %w", err)
	}
	defer closeRows(ctx, rows)
	out := map[key]stored{}
	for rows.Next() {
		var k key
		var stable, checked string
		if err := rows.Scan(&k.ecosystem, &k.name, &stable, &checked); err != nil {
			return nil, fmt.Errorf("read package releases: %w", err)
		}
		var h stored
		if err := json.Unmarshal([]byte(stable), &h.stable); err != nil {
			return nil, fmt.Errorf("read the releases of %s: %w", k.name, err)
		}
		if h.checked, err = time.Parse(time.RFC3339, checked); err != nil {
			return nil, fmt.Errorf("read when %s was checked: %w", k.name, err)
		}
		out[k] = h
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read package releases: %w", err)
	}
	return out, nil
}

// digest identifies the stored versions, whenever they were checked.
func digest(have map[key]stored) string {
	lines := make([]string, 0, len(have))
	for k, h := range have {
		lines = append(lines, k.ecosystem+" "+k.name+" "+strings.Join(h.stable, " "))
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:8])
}

// Stable returns the stable versions vsec update stored for a package, lowest
// first; none when it stored none.
func Stable(ctx context.Context, db *sql.DB, ecosystem, name string) ([]string, error) {
	var data string
	err := db.QueryRowContext(ctx, `SELECT stable FROM package_releases WHERE ecosystem = ? AND package = ?`, ecosystem, normalName(ecosystem, name)).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	var out []string
	if err == nil {
		err = json.Unmarshal([]byte(data), &out)
	}
	if err != nil {
		return nil, fmt.Errorf("read the releases of %s: %w", name, err)
	}
	return out, nil
}

func closeRows(ctx context.Context, rows *sql.Rows) {
	if err := rows.Close(); err != nil {
		slog.Log(ctx, diagnostics.TraceLevel, "close rows", "error", err)
	}
}
