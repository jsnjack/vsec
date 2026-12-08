package fedora

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jsnjack/secscan/internal/diagnostics"
)

// DefaultURL is Bodhi's production API.
const DefaultURL = "https://bodhi.fedoraproject.org"

// DefaultWorkers bounds parallel Bodhi requests. Bodhi takes 15–25 s per page of
// 100 updates, and 8 pages in parallel took as long as one (measured 2026-12-08:
// 8 pages in 19.9 s, no errors); raise this only after measuring how Bodhi reacts.
const DefaultWorkers = 8

const (
	rowsPerPage    = 100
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

	mu       sync.Mutex
	active   int
	requests int
	retries  int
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
		client:  &http.Client{Timeout: requestTimeout},
		slots:   make(chan struct{}, workers),
		backoff: exponentialBackoff,
		sleep:   sleepContext,
	}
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
}

func (e *retryableError) Error() string { return e.err.Error() }
func (e *retryableError) Unwrap() error { return e.err }

// getJSON fetches path with query into out, holding one pool slot for all attempts.
func (p *Pool) getJSON(ctx context.Context, path string, query url.Values, out any) error {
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
	target := p.base + path + "?" + query.Encode()
	var last error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		err := p.attempt(ctx, target, out)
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
		if err := p.sleep(ctx, wait); err != nil {
			return err
		}
	}
	return fmt.Errorf("GET %s: %w", target, last)
}

func (p *Pool) attempt(ctx context.Context, target string, out any) error {
	p.mu.Lock()
	p.requests++
	p.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "secscan")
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
		return &retryableError{err: fmt.Errorf("status %s", resp.Status), retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
		if readErr != nil {
			slog.Log(ctx, diagnostics.TraceLevel, "read Bodhi error body", "error", readErr)
		}
		return fmt.Errorf("status %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	// Bodhi sometimes drops the connection mid-body: retry a body that does not parse.
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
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
	var resp struct {
		Releases []struct {
			Name     string `json:"name"`
			IDPrefix string `json:"id_prefix"`
			State    string `json:"state"`
		} `json:"releases"`
	}
	if err := p.getJSON(ctx, "/releases/", url.Values{"exclude_archived": {"false"}, "rows_per_page": {"100"}}, &resp); err != nil {
		return nil, fmt.Errorf("list Fedora releases: %w", err)
	}
	var out []int
	newestArchived := 0
	for _, r := range resp.Releases {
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

// bodhiUpdate is the part of a Bodhi update secscan reads. Raw keeps the whole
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

// fetchPage returns one page of stable updates of release, pushed since since when
// it is not zero.
func (p *Pool) fetchPage(ctx context.Context, release, page int, since time.Time) ([]bodhiUpdate, int, error) {
	q := url.Values{
		"releases":      {"F" + strconv.Itoa(release)},
		"status":        {"stable"},
		"rows_per_page": {strconv.Itoa(rowsPerPage)},
		"page":          {strconv.Itoa(page)},
	}
	if !since.IsZero() {
		q.Set("pushed_since", since.UTC().Format(pushedLayout))
	}
	var resp updatesPage
	if err := p.getJSON(ctx, "/updates/", q, &resp); err != nil {
		return nil, 0, fmt.Errorf("page %d of Fedora %d: %w", page, release, err)
	}
	updates := make([]bodhiUpdate, 0, len(resp.Updates))
	for _, raw := range resp.Updates {
		var u bodhiUpdate
		if err := json.Unmarshal(raw, &u); err != nil {
			return nil, 0, fmt.Errorf("page %d of Fedora %d: decode update: %w", page, release, err)
		}
		u.Raw = raw
		updates = append(updates, u)
	}
	return updates, resp.Pages, nil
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
