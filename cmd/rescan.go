package cmd

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"

	"github.com/spf13/cobra"
)

func rescanCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "rescan",
		Short: "Match every saved inventory against the newest data",
		Long: `Match every saved inventory against the newest vulnerability data and update
the findings history. It reads only the archive and the local data: no
registry, no git, no network. Inventories already matched with the same data
and vsec version are skipped.

The findings that are new since the last match are printed: as a table on a
terminal, otherwise as TSV on stdout with a Markdown summary appended to
$WAKE_SUMMARY and $GITHUB_STEP_SUMMARY. The daily job runs
vsec update && vsec rescan.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			ctx := c.Context()
			started := time.Now()
			d := newDisplay()
			env, closeEnv, err := environment(ctx, d)
			if err != nil {
				return fail(d, "Rescan", err)
			}
			defer closeEnv()
			data, err := scan.OpenData(ctx, env)
			if err != nil {
				return fail(d, "Rescan", err)
			}
			defer closeData(data)
			res, err := scan.Rescan(ctx, env, data)
			if err != nil {
				return fail(d, "Rescan", err)
			}
			for _, w := range res.Warnings {
				d.Warn(w, "")
			}
			snap := snapshotTime(data.Snapshot)
			fields := []any{"releases", res.Releases, "inventories", res.Inventories, "unchanged", res.Unchanged, "new", res.New, "gone", res.Gone,
				"failed", len(res.Failures), "snapshot", data.Snapshot.Time, "duration", display.Duration(time.Since(started))}
			if res.Inventories == 0 && len(res.Failures) == 0 {
				finish(d, display.OK, fmt.Sprintf("Nothing to rescan: %s already matched with this data · snapshot %s", display.Plural(res.Unchanged, "inventories"), snap), fields...)
				if !display.Interactive(stdout) {
					return report.TSV(stdout, nil)
				}
				return nil
			}
			text := fmt.Sprintf("Rescanned %s of %s in %s · +%s · %d gone · snapshot %s",
				display.Plural(res.Inventories, "inventories"), display.Plural(res.Releases, "releases"), display.Duration(time.Since(started)),
				display.Plural(res.New, "findings"), res.Gone, snap)
			header := report.Header{Title: "New findings", Details: []string{"rescan", "snapshot " + snap}, Unit: "locations", Notes: append(append([]string{}, res.Failures...), res.Warnings...)}
			mark := display.OK
			switch {
			case len(res.Failures) > 0:
				mark = display.Failed
				text = "Rescan failed for " + display.Plural(len(res.Failures), "inventories") + " · " + text
			case res.New > 0:
				mark = display.Warning
			}
			if len(res.Added) > 0 && display.Interactive(stdout) {
				closeDisplay(d)
				if err := report.Terminal(stdout, display.ColorFor(stdout), display.Width(stdout), header, res.Added); err != nil {
					return err
				}
				writeStderr(mark, text)
			} else {
				finish(d, mark, text, fields...)
				if !display.Interactive(stdout) {
					if err := report.TSV(stdout, res.Added); err != nil {
						return err
					}
				}
			}
			if err := report.AppendSummary(header, res.Added); err != nil {
				slog.Warn("write CI summary", "error", err)
			}
			if len(res.Failures) > 0 {
				return ErrReported
			}
			return nil
		},
	}
}
