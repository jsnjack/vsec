package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jsnjack/secscan/internal/diagnostics"
	"github.com/jsnjack/secscan/internal/display"
	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/report"
	"github.com/jsnjack/secscan/internal/scan"
	"github.com/jsnjack/secscan/internal/target"

	"github.com/spf13/cobra"
)

func scanCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "scan [TARGET]",
		Short: "Scan a directory (default .), release tag, image or SBOM",
		Long: `Scan a target and print its findings. TARGET is a directory (default: the
current directory), a release tag of the repository in the current directory,
an image reference (fetched from its registry), an SBOM or a single file.
Prefixes force a kind: dir:, file:, sbom:, registry:, release:, and podman:,
docker:, docker-archive:, oci-archive:, oci-dir: for local images.

On a terminal the findings are printed as a table. Otherwise, as in CI, they
are printed as TSV on stdout, progress and the result as logfmt on stderr, and
a Markdown summary is appended to $WAKE_SUMMARY and $GITHUB_STEP_SUMMARY.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			input := "."
			if len(args) == 1 {
				input = args[0]
			}
			return runScan(c.Context(), input)
		},
	}
}

func runScan(ctx context.Context, input string) error {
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
	if err := printFindings(d, header, out.Findings, c, fields, len(out.Failures) > 0); err != nil {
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

// printFindings prints findings to stdout: a table on a terminal, where the
// table's own result line ends the output, and TSV otherwise, with the result
// as a logfmt line on stderr.
func printFindings(d *display.Display, h report.Header, list []findings.Finding, c report.Counts, fields []any, failed bool) error {
	if display.Interactive(stdout) {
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
