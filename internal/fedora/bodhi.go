package fedora

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/vsec/internal/diagnostics"
)

// DefaultURL is Bodhi's production API.
const DefaultURL = "https://bodhi.fedoraproject.org"

// DefaultWorkers bounds parallel Bodhi requests. Bodhi takes 15–25 s per page of
// 100 updates, and 8 pages in parallel took as long as one (measured 2026-12-08:
// 8 pages in 19.9 s, no errors); raise this only after measuring how Bodhi reacts.
const DefaultWorkers = 8

const (
	// jsonRows is the page size of the JSON API. Bodhi spends about 0.12 s on each
	// update it returns there (100 in 12 s, 5 in 1.5 s; measured 2026-12-08), so a
	// larger page saves nothing and nears requestTimeout.
	jsonRows = 100
	// feedRows is the largest page Bodhi serves (2000 is refused). Its RSS feed
	// renders only titles and notes and takes 5 s for 1000 updates.
	feedRows       = 1000
	requestTimeout = 120 * time.Second
	maxAttempts    = 5
	maxBackoff     = time.Minute
	maxRetryAfter  = 5 * time.Minute
	pushedLayout   = "2006-01-02T15:04:05"
	bodhiLayout    = "2006-01-02 15:04:05"
)

// Pool is the Bodhi client shared by every Fedora source: it bounds the number of
// requests in flight across all of them and counts requests and retries for the
// display.
type Pool struct {
	base    string
	client  *http.Client
	slots   chan struct{}
	backoff func(attempt int) time.Duration
	sleep   func(ctx context.Context, d time.Duration) error
	now     func() time.Time

	mu          sync.Mutex
	active      int
	requests    int
	retries     int
	pausedUntil time.Time // no request starts before it, after Bodhi answered 429
}

// NewPool returns a Bodhi client for base (DefaultURL when empty) that runs at most
// workers requests at once (DefaultWorkers when below 1).
func NewPool(base string, workers int) *Pool {
	if base == "" {
		base = DefaultURL
	}
	if workers < 1 {
		workers = DefaultWorkers
	}
	return &Pool{
		base:    strings.TrimRight(base, "/"),
		client:  &http.Client{Timeout: requestTimeout, Transport: transport(workers)},
		slots:   make(chan struct{}, workers),
		backoff: exponentialBackoff,
		sleep:   sleepContext,
		now:     time.Now,
	}
}

// transport is Go's default transport keeping an idle connection for every
// worker: the default keeps 2 per host, so the other workers repeated the TLS
// handshake for every page.
func transport(workers int) http.RoundTripper {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	t = t.Clone()
	t.MaxIdleConnsPerHost = workers
	return t
}

// Stats describes the pool for the display's counter line, such as
// "Bodhi workers 3/4 · 23 requests · 1 retry".
func (p *Pool) Stats() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	retries := "retries"
	if p.retries == 1 {
		retries = "retry"
	}
	return fmt.Sprintf("Bodhi workers %d/%d · %d requests · %d %s", p.active, cap(p.slots), p.requests, p.retries, retries)
}

// exponentialBackoff waits 2 s, 4 s, 8 s… up to a minute, with up to 50% jitter so
// parallel workers do not retry in step.
func exponentialBackoff(attempt int) time.Duration {
	d := min(time.Duration(1<<attempt)*time.Second, maxBackoff)
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// retryableError marks a failure that another attempt may fix.
type retryableError struct {
	err        error
	retryAfter time.Duration
	throttled  bool // Bodhi answered 429 Too Many Requests
}

func (e *retryableError) Error() string { return e.err.Error() }
func (e *retryableError) Unwrap() error { return e.err }

// getJSON fetches path with query into out, holding one pool slot for all attempts.
func (p *Pool) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	return p.get(ctx, path, query, "application/json", func(r io.Reader) error {
		return json.NewDecoder(r).Decode(out)
	})
}

// get fetches path with query and reads the body with decode, holding one pool
// slot for all attempts.
func (p *Pool) get(ctx context.Context, path string, query url.Values, accept string, decode func(io.Reader) error) error {
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	p.mu.Lock()
	p.active++
	p.mu.Unlock()
	defer func() {
		<-p.slots
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}()
	target := p.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var last error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := p.waitPause(ctx); err != nil {
			return err
		}
		err := p.attempt(ctx, target, accept, decode)
		if err == nil {
			return nil
		}
		var retry *retryableError
		if ctx.Err() != nil || !errors.As(err, &retry) || attempt == maxAttempts {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("GET %s after %d attempts: %w", target, attempt, err)
		}
		last = err
		wait := p.backoff(attempt)
		if retry.retryAfter > 0 {
			wait = min(retry.retryAfter, maxRetryAfter)
		}
		p.mu.Lock()
		p.retries++
		p.mu.Unlock()
		slog.Debug("retry Bodhi request", "url", target, "attempt", attempt, "wait", wait, "error", err)
		if retry.throttled {
			p.pause(wait)
			continue
		}
		if err := p.sleep(ctx, wait); err != nil {
			return err
		}
	}
	return fmt.Errorf("GET %s: %w", target, last)
}

// pause holds every request of the pool for d: Bodhi's 429 limits all of them,
// not only the one that got the answer.
func (p *Pool) pause(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if until := p.now().Add(d); until.After(p.pausedUntil) {
		p.pausedUntil = until
	}
}

// waitPause waits until the pool's pause is over.
func (p *Pool) waitPause(ctx context.Context) error {
	p.mu.Lock()
	wait := p.pausedUntil.Sub(p.now())
	p.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	return p.sleep(ctx, wait)
}

func (p *Pool) attempt(ctx context.Context, target, accept string, decode func(io.Reader) error) error {
	p.mu.Lock()
	p.requests++
	p.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "vsec")
	started := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		return &retryableError{err: fmt.Errorf("request: %w", err)}
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Log(ctx, diagnostics.TraceLevel, "close Bodhi response", "error", err)
		}
	}()
	slog.Log(ctx, diagnostics.TraceLevel, "Bodhi response", "url", target, "status", resp.StatusCode, "took", time.Since(started))
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		drain(ctx, resp.Body)
		return &retryableError{err: fmt.Errorf("status %s", resp.Status), retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
			throttled: resp.StatusCode == http.StatusTooManyRequests}
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
		if readErr != nil {
			slog.Log(ctx, diagnostics.TraceLevel, "read Bodhi error body", "error", readErr)
		}
		return fmt.Errorf("status %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	// Bodhi sometimes drops the connection mid-body: retry a body that does not parse.
	if err := decode(resp.Body); err != nil {
		return &retryableError{err: fmt.Errorf("decode response: %w", err)}
	}
	return nil
}

func drain(ctx context.Context, r io.Reader) {
	if _, err := io.Copy(io.Discard, io.LimitReader(r, 1<<20)); err != nil {
		slog.Log(ctx, diagnostics.TraceLevel, "drain Bodhi response", "error", err)
	}
}

// parseRetryAfter reads a Retry-After header in seconds or as an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// SyncReleases returns the Fedora releases to sync by default, newest first:
// every release Bodhi still supports (current ones, and Branched and Rawhide,
// which Bodhi lists as pending or frozen), and the newest archived release,
// whose images stay common for months after its end of life. Flatpak,
// container, EPEL and ELN releases are left out.
func (p *Pool) SyncReleases(ctx context.Context) ([]int, error) {
	type release struct {
		Name     string `json:"name"`
		IDPrefix string `json:"id_prefix"`
		State    string `json:"state"`
	}
	var releases []release
	for page, pages := 1, 1; page <= pages; page++ {
		var resp struct {
			Releases []release `json:"releases"`
			Pages    int       `json:"pages"`
		}
		q := url.Values{"exclude_archived": {"false"}, "rows_per_page": {"100"}, "page": {strconv.Itoa(page)}}
		if err := p.getJSON(ctx, "/releases/", q, &resp); err != nil {
			return nil, fmt.Errorf("list Fedora releases: %w", err)
		}
		releases = append(releases, resp.Releases...)
		pages = resp.Pages
	}
	var out []int
	newestArchived := 0
	for _, r := range releases {
		if r.IDPrefix != "FEDORA" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(r.Name, "F"))
		if err != nil || "F"+strconv.Itoa(n) != r.Name {
			continue
		}
		switch r.State {
		case "archived":
			newestArchived = max(newestArchived, n)
		case "current", "pending", "frozen":
			out = append(out, n)
		}
	}
	if newestArchived > 0 {
		out = append(out, newestArchived)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out, nil
}

// bodhiUpdate is the part of a Bodhi update vsec reads. Raw keeps the whole
// object for the store.
type bodhiUpdate struct {
	Alias        string       `json:"alias"`
	Type         string       `json:"type"`
	Status       string       `json:"status"`
	Severity     string       `json:"severity"`
	Title        string       `json:"title"`
	Notes        string       `json:"notes"`
	URL          string       `json:"url"`
	DatePushed   *string      `json:"date_pushed"`
	DateStable   *string      `json:"date_stable"`
	DateModified *string      `json:"date_modified"`
	DateSubmit   *string      `json:"date_submitted"`
	DateTesting  *string      `json:"date_testing"`
	Request      string       `json:"request"`   // the state it is queued for, such as stable
	Autotime     bool         `json:"autotime"`  // Bodhi pushes it to stable after StableDays in testing
	Autokarma    bool         `json:"autokarma"` // Bodhi pushes it to stable once Karma is StableKarma
	StableDays   int          `json:"stable_days"`
	Karma        int          `json:"karma"`
	StableKarma  int          `json:"stable_karma"`
	Builds       []bodhiBuild `json:"builds"`
	Bugs         []bodhiBug   `json:"bugs"`
	Raw          json.RawMessage
}

type bodhiBuild struct {
	NVR   string `json:"nvr"`
	Epoch *int   `json:"epoch"`
	Type  string `json:"type"`
}

type bodhiBug struct {
	ID       int    `json:"bug_id"`
	Title    string `json:"title"`
	Security bool   `json:"security"`
}

type updatesPage struct {
	Updates []json.RawMessage `json:"updates"`
	Page    int               `json:"page"`
	Pages   int               `json:"pages"`
	Total   int               `json:"total"`
}

// releaseInfo is the part of a Bodhi release vsec reads.
type releaseInfo struct {
	State      string  `json:"state"`
	ReleasedOn *string `json:"released_on"`
	EOL        *string `json:"eol"`
}

// fullFrom returns the push date from which every update of release can matter to
// an image built from its repositories, so a first sync reads all of them as JSON;
// older updates were built before the release's GA compose, which has newer
// builds. It is 60 days before the GA, ahead of the final freeze. Bodhi gives the
// GA date only from Fedora 44 on; for an older release it is 15 months before the
// end of life, as Fedora supports a release until four weeks after the release
// two later, about 13 months after its own (Fedora 40 to 43: 1.5 to 2.5 months
// before the GA). A release before its GA, such as Rawhide, gives zero: every
// update matters.
func (p *Pool) fullFrom(ctx context.Context, release int) (time.Time, error) {
	var r releaseInfo
	if err := p.getJSON(ctx, "/releases/F"+strconv.Itoa(release), nil, &r); err != nil {
		return time.Time{}, fmt.Errorf("read Fedora %d release: %w", release, err)
	}
	return fullFromRelease(r), nil
}

func fullFromRelease(r releaseInfo) time.Time {
	day := func(s *string) time.Time {
		if s == nil {
			return time.Time{}
		}
		t, err := time.Parse(time.DateOnly, *s)
		if err != nil {
			return time.Time{}
		}
		return t
	}
	if ga := day(r.ReleasedOn); !ga.IsZero() {
		return ga.AddDate(0, 0, -60)
	}
	if eol := day(r.EOL); !eol.IsZero() && (r.State == "archived" || r.State == "current") {
		return eol.AddDate(0, -15, 0)
	}
	return time.Time{}
}

// updatesQuery selects the stable updates of release, of type typ when it is not
// empty, pushed since since when it is not zero.
func updatesQuery(release int, typ string, since time.Time) url.Values {
	q := url.Values{
		"releases": {"F" + strconv.Itoa(release)},
		"status":   {"stable"},
	}
	if typ != "" {
		q.Set("type", typ)
	}
	if !since.IsZero() {
		q.Set("pushed_since", since.UTC().Format(pushedLayout))
	}
	return q
}

// countUpdates returns how many stable updates of release match typ and since.
func (p *Pool) countUpdates(ctx context.Context, release int, typ string, since time.Time) (int, error) {
	q := updatesQuery(release, typ, since)
	q.Set("rows_per_page", "1")
	q.Set("page", "1")
	var resp updatesPage
	if err := p.getJSON(ctx, "/updates/", q, &resp); err != nil {
		return 0, fmt.Errorf("count updates of Fedora %d: %w", release, err)
	}
	return resp.Total, nil
}

// fetchPage returns one page of jsonRows stable updates of release, of type typ
// when it is not empty, pushed since since when it is not zero.
func (p *Pool) fetchPage(ctx context.Context, release int, typ string, page int, since time.Time) ([]bodhiUpdate, error) {
	q := updatesQuery(release, typ, since)
	q.Set("rows_per_page", strconv.Itoa(jsonRows))
	q.Set("page", strconv.Itoa(page))
	updates, err := p.getUpdates(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("page %d of Fedora %d: %w", page, release, err)
	}
	return updates, nil
}

// fetchAliases returns the updates with the given aliases, at most jsonRows.
func (p *Pool) fetchAliases(ctx context.Context, aliases []string) ([]bodhiUpdate, error) {
	q := url.Values{"alias": aliases, "rows_per_page": {strconv.Itoa(jsonRows)}}
	updates, err := p.getUpdates(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("%d updates by alias: %w", len(aliases), err)
	}
	return updates, nil
}

func (p *Pool) getUpdates(ctx context.Context, q url.Values) ([]bodhiUpdate, error) {
	var resp updatesPage
	if err := p.getJSON(ctx, "/updates/", q, &resp); err != nil {
		return nil, err
	}
	updates := make([]bodhiUpdate, 0, len(resp.Updates))
	for _, raw := range resp.Updates {
		var u bodhiUpdate
		if err := json.Unmarshal(raw, &u); err != nil {
			return nil, fmt.Errorf("decode update: %w", err)
		}
		u.Raw = raw
		updates = append(updates, u)
	}
	return updates, nil
}

// rssFeed is the part of Bodhi's RSS feed vsec reads: the update's link, which
// ends in its alias, its title, and its notes rendered as HTML. The feed has no
// type, builds with epochs or bugs.
type rssFeed struct {
	Items []struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		Description string `xml:"description"`
	} `xml:"channel>item"`
}

// fetchFeedPage reads one page of feedRows stable updates of release from Bodhi's
// RSS feed and returns the aliases of all of them and of those whose title or
// notes name a CVE.
func (p *Pool) fetchFeedPage(ctx context.Context, release, page int) (all, named []string, err error) {
	q := updatesQuery(release, "", time.Time{})
	q.Set("rows_per_page", strconv.Itoa(feedRows))
	q.Set("page", strconv.Itoa(page))
	if all, named, err = p.readFeed(ctx, q); err != nil {
		return nil, nil, fmt.Errorf("feed page %d of Fedora %d: %w", page, release, err)
	}
	return all, named, nil
}

// readFeed reads the page of Bodhi's RSS feed that q selects and returns the
// aliases of its updates, and of those whose title or notes name a CVE.
func (p *Pool) readFeed(ctx context.Context, q url.Values) (all, named []string, err error) {
	var feed rssFeed
	err = p.get(ctx, "/rss/updates/", q, "application/rss+xml", func(r io.Reader) error {
		return xml.NewDecoder(r).Decode(&feed)
	})
	if err != nil {
		return nil, nil, err
	}
	for _, it := range feed.Items {
		alias := path.Base(strings.TrimRight(strings.TrimSpace(it.Link), "/"))
		if !strings.HasPrefix(alias, "FEDORA-") {
			return nil, nil, fmt.Errorf("no update alias in link %q", it.Link)
		}
		all = append(all, alias)
		if cveRE.MatchString(it.Title) || cveRE.MatchString(it.Description) {
			named = append(named, alias)
		}
	}
	return all, named, nil
}

// parseBodhiTime reads Bodhi's "2026-12-08 01:30:50", which is UTC.
func parseBodhiTime(s *string) time.Time {
	if s == nil || *s == "" {
		return time.Time{}
	}
	t, err := time.ParseInLocation(bodhiLayout, *s, time.UTC)
	if err != nil {
		return time.Time{}
	}
	return t
}
