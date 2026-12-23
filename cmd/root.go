// Package cmd wires the Cobra commands to the scan, data and report packages.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/diagnostics"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/store"

	"github.com/spf13/cobra"
)

// Version is set at build time via ldflags.
var Version = "dev"

// ErrReported is returned when the command already printed its failure; main
// exits with status 1 without printing it again.
var ErrReported = errors.New("failed")

var (
	configPath string
	debug      bool
	trace      bool
	settings   *config.Config
	logCloser  io.Closer
	logs       = &switchWriter{w: os.Stderr}
	stdout     = os.Stdout
	stderr     = os.Stderr
)

var root = &cobra.Command{
	Use:   "vsec [TARGET...]",
	Short: "Find known vulnerabilities in what a product ships, and keep them for every release",
	Long: `Find known vulnerabilities in what a product ships, and keep them for every release.

Without a command, vsec is vsec scan: it scans its targets with the same flags,
and the current directory when there are none. See vsec scan --help for what a
TARGET can be.

A target named like a command, such as a directory called update, needs a
path prefix: vsec ./update.

For coding agents and scripts:

  vsec TARGET --format json       the fix plan, one change per line: what to
                                  upgrade, to which version, where it is and
                                  what that fixes, the worst first
  vsec TARGET --fail-on fixable   exit status 1 while anything is fixable
  vsec diff --base main           what this branch fixed and added, against
                                  the commit where it left main
  vsec explain ID TARGET          whether one vulnerability affects it, and why

  Without a terminal the default is TSV with every finding in every image,
  about 1 MB for two dozen images; the JSON has each vulnerability once.

  To bring the fixable ones to 0: run vsec . --format json in the repository,
  make the first change in "fix", run the project's tests, and scan again,
  until "fix" is empty. "to" is the lowest version that fixes everything
  listed: a newer one is fine, such as one another change requires.
  "needed_by" lists the packages that need it: one with "allows_fix": false
  has to be upgraded with it. Entries in "no_fix_yet" wait for a release that
  does not exist yet: leave them. A scan of an image reads what was built, so
  it shows a fix only after the image is built again.

  The result is also the last line on stderr, with fixable= and open=:
  result=warning means something is fixable, result=ok that nothing is, though
  vulnerabilities with no fix yet can be open. Exit status: 0 done, also with
  open vulnerabilities; 1 an error, a part that could not be read ("failures")
  or --fail-on. An unread base image is only a warning, but the plan then says
  "complete": false.

  Vulnerability data older than 4 hours is updated first, which takes about a
  minute, and the first update on a machine about 10. vsec never asks a
  question and never changes what it scans.`,
	Example: `  vsec                                       # the current directory
  vsec github.com/acme/shop@v1.4.2           # the repository at a tag
  vsec ghcr.io/acme/shop:1.4.2 --html        # one image, as an HTML page
  vsec . --format json                       # what to fix here, for an agent or a script
  vsec explain CVE-2026-12345 ghcr.io/acme/shop:1.4.2   # whether it affects the image, and why
  vsec update && vsec rescan                 # the daily job`,
	Args: notACommand,
	// Typos up to two letters off, as cobra's own unknown command error.
	SuggestionsMinimumDistance: 2,
	SilenceUsage:               true,
	SilenceErrors:              true,
}

func init() {
	root.Version = Version
	root.SetVersionTemplate("{{.Version}}\n")
	root.Flags().Bool("version", false, "Print the version and exit")
	root.PersistentFlags().StringVarP(&configPath, "config", "c", "", "User config file (default: XDG vsec/config.toml)")
	root.PersistentFlags().BoolVarP(&debug, "debug", "d", false, "Verbose diagnostics on stderr")
	root.PersistentFlags().BoolVar(&trace, "trace", false, "Detailed diagnostics in ~/.cache/vsec/vsec.log, emptied at start")
	root.PersistentPreRunE = func(c *cobra.Command, _ []string) error {
		logger, closer, err := diagnostics.Setup(debug, trace, logs)
		if err != nil {
			return fmt.Errorf("set up diagnostics: %w", err)
		}
		logCloser = closer
		slog.SetDefault(logger)
		path, explicit := configPath, configPath != ""
		if !explicit {
			if path, err = config.DefaultPath(); err != nil {
				return err
			}
		}
		settings, err = config.Load(path, explicit)
		return err
	}
	addScan(root)
	root.AddCommand(updateCommand(), scanCommand(), diffCommand(), explainCommand(), rescanCommand(), reportCommand())
}

// notACommand refuses a first argument that looks like a mistyped command,
// such as scna, with the command meant: a bare word is never a target, and
// the list of target forms would not say what went wrong. An existing path,
// or an argument with / : @ or . in it, is always a target.
func notACommand(c *cobra.Command, args []string) error {
	if len(args) == 0 || strings.ContainsAny(args[0], "/:@.") {
		return nil
	}
	if _, err := os.Stat(args[0]); err == nil {
		return nil
	}
	if names := c.SuggestionsFor(args[0]); len(names) > 0 {
		return fmt.Errorf("unknown command %q for %q\n\nThe nearest command:\n\t%s",
			args[0], c.CommandPath(), strings.Join(names, "\n\t"))
	}
	return nil
}

// Execute runs the command line, cancelled by an interrupt or SIGTERM. The first
// signal cancels the run, which then reports what it finished; a second one
// ends the process at once, in case some step does not stop.
func Execute() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		<-ctx.Done()
		cancel()
	}()
	defer func() {
		if logCloser != nil {
			if err := logCloser.Close(); err != nil {
				slog.Warn("close trace log", "error", err)
			}
		}
	}()
	err := root.ExecuteContext(ctx)
	if err == nil || errors.Is(err, ErrReported) {
		return err
	}
	if fix := datasync.FixOf(err); fix != "" {
		return fmt.Errorf("vsec: %w\n  Fix: %s", err, fix)
	}
	return fmt.Errorf("vsec: %w", err)
}

// switchWriter sends diagnostics to stderr, or through the display while one is
// drawing, so log lines do not break the live frame.
type switchWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *switchWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	w := s.w
	s.mu.Unlock()
	return w.Write(p)
}

func (s *switchWriter) set(w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.w = w
}

// newDisplay starts the display on stderr and routes diagnostics through it.
func newDisplay() *display.Display {
	d := display.New(os.Stderr)
	logs.set(d)
	return d
}

// closeDisplay stops the display without a result line.
func closeDisplay(d *display.Display) {
	logs.set(os.Stderr)
	if err := d.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close display", "error", err)
	}
}

// finish prints the result line and stops the display.
func finish(d *display.Display, mark display.Mark, text string, fields ...any) {
	logs.set(os.Stderr)
	if err := d.Finish(mark, text, fields...); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "finish display", "error", err)
	}
}

// fail prints err as the result line, with its fix, and returns ErrReported. A
// run whose context is done is reported as cancelled, whatever err says: git
// or podman killed by the cancel returns "signal: killed". The context is the
// root command's, which ExecuteContext gives every command.
func fail(d *display.Display, what string, err error) error {
	if ctx := root.Context(); errors.Is(err, context.Canceled) || ctx != nil && ctx.Err() != nil {
		finish(d, display.Cancelled, what+" cancelled", "error", "cancelled")
		return ErrReported
	}
	fix := datasync.FixOf(err)
	fields := []any{"error", err.Error()}
	if fix != "" {
		fields = append(fields, "fix", fix)
	}
	finish(d, display.Failed, what+" failed: "+err.Error(), fields...)
	if d.Live() && fix != "" {
		if _, werr := fmt.Fprintln(os.Stderr, "      Fix: "+fix); werr != nil {
			slog.Log(context.Background(), diagnostics.TraceLevel, "write fix", "error", werr)
		}
	}
	return ErrReported
}

// environment opens what every command but report needs. close releases it.
func environment(ctx context.Context, d *display.Display) (env *scan.Env, closeAll func(), err error) {
	dbPath, err := store.DefaultPath()
	if err != nil {
		return nil, nil, err
	}
	cache, err := store.CacheDir()
	if err != nil {
		return nil, nil, err
	}
	st, err := store.OpenWith(ctx, dbPath, store.Options{Notify: d.Println, Holds: scan.Holds(cache)})
	if err != nil {
		return nil, nil, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		closeStore(st)
		return nil, nil, fmt.Errorf("find working directory: %w", err)
	}
	env = &scan.Env{
		Config:   settings,
		Store:    st,
		Archive:  inventory.NewArchive(settings.Archive),
		Registry: registry.New(filepath.Join(cache, "layers")),
		CacheDir: cache,
		Version:  Version,
		Display:  d,
		Cwd:      cwd,
		Started:  time.Now(),
	}
	return env, func() { closeStore(st) }, nil
}

func closeStore(st *store.Store) {
	if err := st.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close store", "error", err)
	}
}

func closeData(d *scan.Data) {
	if err := d.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close Grype database", "error", err)
	}
}
