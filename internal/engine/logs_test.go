package engine

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/anchore/go-logger"

	"github.com/jsnjack/vsec/internal/diagnostics"
)

// records keeps the log records at or above a level.
type records struct {
	level slog.Level
	mu    sync.Mutex
	got   []string
}

func (r *records) Enabled(_ context.Context, l slog.Level) bool { return l >= r.level }
func (r *records) WithAttrs([]slog.Attr) slog.Handler           { return r }
func (r *records) WithGroup(string) slog.Handler                { return r }
func (r *records) Handle(_ context.Context, rec slog.Record) error {
	line := fmt.Sprintf("%s %s", rec.Level, rec.Message)
	rec.Attrs(func(a slog.Attr) bool {
		line += " " + a.String()
		return true
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, line)
	return nil
}

func (r *records) lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// logTo makes a handler at level the default logger for one test.
func logTo(t *testing.T, level slog.Level) *records {
	r := &records{level: level}
	old := slog.Default()
	slog.SetDefault(slog.New(r))
	t.Cleanup(func() { slog.SetDefault(old) })
	return r
}

// The libraries' errors and warnings show with --debug, the rest only in the
// trace log, all with the library's name and fields.
func TestLibraryLogger(t *testing.T) {
	l := libraryLogger{fields: []any{"lib", "syft"}}
	log := func() {
		l.Nested("task", "rpm").WithFields(logger.Fields{"b": 2, "a": 1}, "path", "/x").Warnf("cannot read %s", "rpmdb")
		l.Errorf("failed")
		l.Infof("cataloging")
		l.Debug("found ", 3, " packages")
		l.Tracef("indexing %s", "/usr")
	}
	cases := []struct {
		name  string
		level slog.Level
		want  []string
	}{
		{"default", slog.LevelWarn, nil},
		{"--debug", slog.LevelDebug, []string{
			"DEBUG cannot read rpmdb lib=syft task=rpm a=1 b=2 path=/x",
			"DEBUG failed lib=syft",
		}},
		{"--trace", diagnostics.TraceLevel, []string{
			"DEBUG cannot read rpmdb lib=syft task=rpm a=1 b=2 path=/x",
			"DEBUG failed lib=syft",
			"DEBUG-4 cataloging lib=syft",
			"DEBUG-4 found 3 packages lib=syft",
			"DEBUG-4 indexing /usr lib=syft",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := logTo(t, c.level)
			log()
			if got := r.lines(); !slices.Equal(got, c.want) {
				t.Errorf("logged\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

// Syft's messages reach the logger that is the default when it logs, which
// cmd sets only after the engine package is loaded.
func TestLibraryLogsReachSlog(t *testing.T) {
	r := logTo(t, diagnostics.TraceLevel)
	if _, _, err := CatalogDir(context.Background(), t.TempDir(), nil, "test"); err != nil {
		t.Fatal(err)
	}
	for _, line := range r.lines() {
		if slices.Contains(strings.Fields(line), "lib=syft") {
			return
		}
	}
	t.Errorf("no Syft message logged; got %q", r.lines())
}
