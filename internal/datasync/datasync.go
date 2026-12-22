// Package datasync runs every vulnerability data source in parallel for
// `vsec update` and records the data snapshot.
package datasync

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/store"
)

// Progress receives a running source's progress; display.Task implements it.
type Progress interface {
	Status(text string)
	Progress(done, total int, unit string)
}

// Result is what one source did in one run.
type Result struct {
	Text     string    // summary on a terminal, such as "+62 updates · 14 security"
	Fields   []any     // the same summary as logfmt key-value pairs
	Changed  bool      // whether the source's data changed
	DataTime time.Time // time of the data itself, such as the Grype database build
	Version  string    // identifies the data, such as a checksum
}

// Source is one vulnerability data source.
type Source interface {
	ID() string    // stable name in logs and the snapshot, such as fedora-44
	Label() string // name on a terminal, such as Fedora 44
	// Sync updates the source's data. A source that fails after it changed its
	// data returns, with the error, the Version and DataTime of what it now holds.
	Sync(ctx context.Context, p Progress) (Result, error)
}

// Optional is a Source that matching can do without. When it fails, Run warns
// and does not fail.
type Optional interface {
	Source
	Optional()
}

// FixError carries the command or step that fixes an error.
type FixError struct {
	Err error
	Fix string
}

func (e *FixError) Error() string { return e.Err.Error() }
func (e *FixError) Unwrap() error { return e.Err }

// WithFix attaches a fix to err.
func WithFix(err error, fix string) error {
	if err == nil {
		return nil
	}
	return &FixError{Err: err, Fix: fix}
}

// FixOf returns the fix attached to err, or "".
func FixOf(err error) string {
	var fe *FixError
	if errors.As(err, &fe) {
		return fe.Fix
	}
	return ""
}

// Summary is the outcome of one run.
type Summary struct {
	Snapshot *store.Snapshot
	Changed  int
	Failed   int // sources that failed, without the optional ones
	Warned   int // optional sources that failed
	Sources  int
	Elapsed  time.Duration
}

// Run syncs every source in parallel, each on its own display line, and records a
// snapshot that keeps the previous state of every source that failed. It returns
// an error when the run was cancelled or any source failed that is not Optional;
// the snapshot is still written.
func Run(ctx context.Context, st *store.Store, sources []Source, disp *display.Display, version string) (Summary, error) {
	started := time.Now()
	previous, err := st.LatestSnapshot(ctx)
	if err != nil {
		return Summary{}, fmt.Errorf("read previous snapshot: %w", err)
	}
	states := make([]store.SourceState, len(sources))
	errs := make([]error, len(sources))
	warned := make([]bool, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			task := disp.Task(src.ID(), src.Label())
			checked := time.Now()
			res, err := src.Sync(ctx, task)
			if err != nil {
				if _, optional := src.(Optional); optional && ctx.Err() == nil {
					warned[i] = true
					task.Warn(err.Error(), FixOf(err))
				} else {
					errs[i] = fmt.Errorf("%s: %w", src.Label(), err)
					task.Fail(err, FixOf(err))
				}
				// The last successful check stays, and a source that never had one
				// stays unchecked, so scans still say it was never updated.
				var state store.SourceState
				if old := previous.Source(src.ID()); old != nil {
					state = *old
				}
				if res.Version != "" {
					state.Version, state.DataTime = res.Version, res.DataTime
				}
				state.Name, state.Error, state.Changed = src.ID(), err.Error(), false
				states[i] = state
				return
			}
			fields := append(append([]any{}, res.Fields...), "changed", res.Changed)
			task.Done(res.Text, fields...)
			states[i] = store.SourceState{Name: src.ID(), CheckedAt: checked, DataTime: res.DataTime, Version: res.Version, Changed: res.Changed}
		}()
	}
	wg.Wait()
	sum := Summary{Sources: len(sources), Elapsed: time.Since(started)}
	for i := range states {
		if errs[i] != nil {
			sum.Failed++
		}
		if warned[i] {
			sum.Warned++
		}
		if states[i].Changed && errs[i] == nil {
			sum.Changed++
		}
	}
	// A cancelled run keeps what it fetched but records no snapshot: its sources
	// are incomplete.
	if ctx.Err() != nil {
		return sum, ctx.Err()
	}
	snap := &store.Snapshot{Time: time.Now().UTC(), Version: version, Sources: states}
	// Sources that this run did not include keep their last state.
	if previous != nil {
		for _, old := range previous.Sources {
			if snap.Source(old.Name) == nil {
				old.Changed = false
				snap.Sources = append(snap.Sources, old)
			}
		}
	}
	if err := st.RecordSnapshot(ctx, snap); err != nil {
		return sum, fmt.Errorf("record snapshot: %w", err)
	}
	sum.Snapshot = snap
	if sum.Failed > 0 {
		return sum, errors.Join(errs...)
	}
	return sum, nil
}
