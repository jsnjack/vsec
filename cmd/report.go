package cmd

import (
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/jsnjack/secscan/internal/datasync"
	"github.com/jsnjack/secscan/internal/display"
	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/report"
	"github.com/jsnjack/secscan/internal/store"

	"github.com/spf13/cobra"
)

func reportCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "report <product> <release>",
		Short: "Print the open findings of a saved release",
		Long: `Print the open findings of a saved release from the findings history, as of
the last scan or rescan. Run secscan rescan first for the newest data.

On a terminal the findings are printed as a table; otherwise as TSV on stdout,
with a Markdown summary appended to $WAKE_SUMMARY and $GITHUB_STEP_SUMMARY.`,
		Args: cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			ctx := c.Context()
			product, release := args[0], args[1]
			dbPath, err := store.DefaultPath()
			if err != nil {
				return err
			}
			st, err := store.Open(ctx, dbPath)
			if err != nil {
				return err
			}
			defer closeStore(st)
			r, err := st.Release(ctx, product, release)
			if err != nil {
				return err
			}
			if r == nil {
				return datasync.WithFix(fmt.Errorf("release %s %s is not saved", product, release), "run secscan scan "+release+" in a clone of "+product)
			}
			ids := make([]string, 0, len(r.Inventories))
			images := 0
			for name, id := range r.Inventories {
				ids = append(ids, id)
				if name != "source" {
					images++
				}
			}
			sort.Strings(ids)
			hist, err := st.OpenFindings(ctx, ids)
			if err != nil {
				return err
			}
			list := make([]findings.Finding, len(hist))
			for i, h := range hist {
				list[i] = h.Finding
			}
			report.Sort(list)
			oldest, never, err := st.OldestMatch(ctx, ids)
			if err != nil {
				return err
			}
			details := []string{"commit " + r.Commit[:min(7, len(r.Commit))], display.Plural(images, "images"), "scanned " + r.Scanned.UTC().Format(time.DateOnly)}
			if !oldest.IsZero() {
				details = append(details, "matched "+oldest.UTC().Format(time.DateOnly+" 15:04 UTC"))
			}
			if never > 0 {
				details = append(details, display.Plural(never, "inventories")+" never matched")
			}
			h := report.Header{Title: product + " " + release, Details: details, Unit: "locations"}
			if display.Interactive(stdout) {
				if err := report.Terminal(stdout, display.ColorFor(stdout), display.Width(stdout), h, list); err != nil {
					return err
				}
			} else {
				c := report.Count(list)
				fields := append([]any{"product", product, "release", release, "commit", r.Commit, "images", images}, countFields(c)...)
				if !oldest.IsZero() {
					fields = append(fields, "matched", oldest)
				}
				if _, err := fmt.Fprintln(stderr, "result=ok "+display.Logfmt(fields...)); err != nil {
					return fmt.Errorf("write result: %w", err)
				}
				if err := report.TSV(stdout, list); err != nil {
					return err
				}
			}
			if err := report.AppendSummary(h, list); err != nil {
				slog.Warn("write CI summary", "error", err)
			}
			return nil
		},
	}
}
