package scan

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
)

// A source inventory without govulncheck's results would be saved for good
// without the GO ids only govulncheck finds, so any module it cannot check
// fails the scan with the module and the reason.
func TestSourceGovulnFails(t *testing.T) {
	root := t.TempDir()
	for _, m := range []string{"app", "tools"} {
		writeFile(t, filepath.Join(root, m, "go.mod"), "module example.com/"+m+"\n")
	}
	modules := []string{"/app", "/tools"}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name  string
		ctx   context.Context
		path  bool // whether the go command is on PATH
		want  []string
		fix   string
		cause error
	}{
		{"no go command", context.Background(), false, []string{"govulncheck cannot check 2 Go modules (/app, /tools): no go command"}, "install Go and put the go command on PATH", nil},
		{"modules govulncheck cannot check", context.Background(), true, []string{"govulncheck /app: ", "govulncheck /tools: ", "open vulnerability database"}, "", nil},
		{"a cancelled scan", cancelled, true, nil, "", context.Canceled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !c.path {
				t.Setenv("PATH", t.TempDir())
			}
			d := &Data{GoDB: t.TempDir()} // no database: every run fails
			task := display.New(io.Discard).Task("source", "Source")
			got, err := sourceGovuln(c.ctx, d, root, modules, task)
			if err == nil || got != nil {
				t.Fatalf("sourceGovuln = %v, %v; want an error and no findings", got, err)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q, want it to say %q", err, w)
				}
			}
			if f := datasync.FixOf(err); f != c.fix {
				t.Errorf("fix %q, want %q", f, c.fix)
			}
			if c.cause != nil && !errors.Is(err, c.cause) {
				t.Errorf("error %v, want %v", err, c.cause)
			}
		})
	}
}

// Each source-mode run can need 2 GB, so runs never overlap, also those of
// different targets, and the garbage collector's setting is put back after.
func TestSourceSlot(t *testing.T) {
	for _, c := range []struct {
		name, gogc string
		during     int
	}{
		{"tightens the garbage collector", "", sourceGCPercent},
		{"keeps the user's GOGC", "80", 100}, // the runtime read GOGC at its start: 100 is set below
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("GOGC", c.gogc)
			defer debug.SetGCPercent(debug.SetGCPercent(100))
			var running, overlaps, wrong atomic.Int32
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					err := withSourceSlot(context.Background(), func() error {
						if running.Add(1) > 1 {
							overlaps.Add(1)
						}
						got := debug.SetGCPercent(c.during)
						if got != c.during {
							wrong.Add(1)
						}
						time.Sleep(5 * time.Millisecond)
						running.Add(-1)
						return nil
					})
					if err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			if n := overlaps.Load(); n > 0 {
				t.Errorf("%d runs overlapped", n)
			}
			if n := wrong.Load(); n > 0 {
				t.Errorf("%d runs did not have GC percent %d", n, c.during)
			}
			if got := debug.SetGCPercent(100); got != 100 {
				t.Errorf("GC percent %d after the runs, want 100", got)
			}
		})
	}
}

// A cancelled scan does not wait for another target's run to finish.
func TestSourceSlotCancelled(t *testing.T) {
	sourceSlot <- struct{}{}
	defer func() { <-sourceSlot }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := withSourceSlot(ctx, func() error { t.Error("ran without the slot"); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v, want %v", err, context.Canceled)
	}
}
