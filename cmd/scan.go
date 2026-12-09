package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/jsnjack/secscan/internal/diagnostics"
	"github.com/jsnjack/secscan/internal/display"
	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/report"
	"github.com/jsnjack/secscan/internal/scan"
	"github.com/jsnjack/secscan/internal/target"

	"github.com/spf13/cobra"
)

func scanCommand() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "scan [TARGET]",
		Short: "Scan a directory (default .), release tag, image or SBOM",
		Long: `Scan a target and print its findings. TARGET is a directory (default: the
current directory), a release tag of the repository in the current directory,
an image reference (fetched from its registry), an SBOM or a single file.
Prefixes force a kind: dir:, file:, sbom:, registry:, release:, and podman:,
docker:, docker-archive:, oci-archive:, oci-dir: for local images.

On a terminal the findings are printed as a table. Otherwise, as in CI, they
are printed as TSV on stdout, progress and the result as logfmt on stderr, and
a Markdown summary is appended to $WAKE_SUMMARY and $GITHUB_STEP_SUMMARY.

--format html writes a page to read in a browser: on a terminal it is saved
under ~/.cache/secscan/reports and opened, otherwise it is written to stdout.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if err := checkFormat(format); err != nil {
				return err
			}
			input := "."
			if len(args) == 1 {
				input = args[0]
			}
			return runScan(c.Context(), input, format)
		},
	}
	addFormatFlag(cmd, &format)
	return cmd
}

func runScan(ctx context.Context, input, format string) error {
	d := newDisplay()
	env, closeEnv, err := environment(ctx, d)
	if err != nil {
		return fail(d, "Scan", err)
	}
	defer closeEnv()
	t, err := target.Detect(ctx, input, env.Cwd, scan.IsTag(env.Cwd))
	if err != nil {
		return fail(d, "Scan", err)
	}
	data, err := scan.OpenData(ctx, env)
	if err != nil {
		return fail(d, "Scan", err)
	}
	defer closeData(data)
	out, err := scan.Run(ctx, env, data, t)
	if err != nil {
		return fail(d, "Scan", err)
	}
	header := out.Header(data.Snapshot)
	for _, w := range out.Warnings {
		d.Warn(w, "")
	}
	for _, f := range out.Failures {
		d.Warn(f, "")
	}
	c := report.Count(out.Findings)
	fields := countFields(c)
	fields = append([]any{"target", out.Title, "kind", t.Kind.String(), "saved", out.Saved}, fields...)
	if out.Saved {
		fields = append(fields, "new", out.Changes.New, "gone", out.Changes.Gone)
	}
	fields = append(fields, "warnings", len(out.Warnings), "failures", len(out.Failures), "snapshot", data.Snapshot.Time)
	name := out.Title
	if strings.Contains(name, "/") {
		name = path.Base(name)
	}
	page := report.Page{Generated: time.Now(), Version: Version, Policy: out.Policy}
	if format == formatHTML && out.Saved {
		if page, err = savedPage(ctx, env, out); err != nil {
			return fail(d, "Scan", err)
		}
	}
	if err := printFindings(d, header, out.Findings, c, fields, len(out.Failures) > 0, format, name, page); err != nil {
		return err
	}
	header.Notes = append(append([]string{}, out.Failures...), out.Warnings...)
	if err := report.AppendSummary(header, out.Findings); err != nil {
		slog.Warn("write CI summary", "error", err)
	}
	if len(out.Failures) > 0 {
		return ErrReported
	}
	return nil
}

// savedPage gives the HTML report of a saved scan when the findings history
// first saw each finding, so deadlines count from then.
func savedPage(ctx context.Context, env *scan.Env, out *scan.Outcome) (report.Page, error) {
	set := map[string]bool{}
	var ids []string
	for _, f := range out.Findings {
		if f.Inventory != "" && !set[f.Inventory] {
			set[f.Inventory] = true
			ids = append(ids, f.Inventory)
		}
	}
	hist, err := env.Store.OpenFindings(ctx, ids)
	if err != nil {
		return report.Page{}, err
	}
	return htmlPage(ctx, env.Store, hist, out.Policy)
}

// printFindings prints findings to stdout: a table on a terminal, where the
// table's own result line ends the output, and TSV otherwise, with the result
// as a logfmt line on stderr. --format html writes the HTML report instead,
// named after name; --format tsv prints TSV on a terminal too.
func printFindings(d *display.Display, h report.Header, list []findings.Finding, c report.Counts, fields []any, failed bool, format, name string, page report.Page) error {
	if format == formatHTML && display.Interactive(stdout) {
		closeDisplay(d)
		return writeHTML(h, list, page, name, failed)
	}
	if format == "" && display.Interactive(stdout) {
		closeDisplay(d)
		if err := report.Terminal(stdout, display.ColorFor(stdout), display.Width(stdout), h, list); err != nil {
			return err
		}
		if failed {
			writeStderr(display.Failed, "some parts could not be read; see the failed lines above")
		}
		return nil
	}
	mark, text := display.OK, resultText(c)
	switch {
	case failed:
		mark, text = display.Failed, text+" · some parts could not be read"
	case c.Open > 0:
		mark = display.Warning
	}
	finish(d, mark, text, fields...)
	if format == formatHTML {
		return report.HTML(stdout, h, list, page)
	}
	return report.TSV(stdout, list)
}

// writeStderr prints a result line after a table on stdout.
func writeStderr(mark display.Mark, text string) {
	if _, err := fmt.Fprintf(stderr, "  %s %s\n", mark, text); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "write result", "error", err)
	}
}

// countFields are the counts of the logfmt result line.
func countFields(c report.Counts) []any {
	fields := []any{"open", c.Open}
	for s := findings.Critical; s >= findings.Unknown; s-- {
		fields = append(fields, strings.ToLower(s.String()), c.BySeverity[s])
	}
	return append(fields, "kev", c.KEV, "not_shipped", c.NotShipped, "not_present", c.NotPresent)
}

func resultText(c report.Counts) string {
	var parts []string
	for s := findings.Critical; s >= findings.Unknown; s-- {
		if n := c.BySeverity[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(s.String())))
		}
	}
	text := fmt.Sprintf("%d open findings", c.Open)
	if len(parts) > 0 {
		text += ": " + strings.Join(parts, ", ")
	}
	return text
}
