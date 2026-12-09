package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/diagnostics"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/target"

	"github.com/spf13/cobra"
)

func scanCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan [TARGET...]",
		Short: "Scan directories (default .), releases, images or SBOMs",
		Long: `Scan targets and print their findings. A TARGET is a directory (default: the
current directory), a release as product@version, an image reference (fetched
from its registry), an SBOM or a single file. Inside a clone of a product a
bare tag, such as v1.4.2, is a release too.

A release is read at its commit: the source from git, and the images the
product's images setting names, from their registry. product@version fetches
the tag from the product's remote, so it works in any directory.

Prefixes force a kind: dir:, file:, sbom:, registry:, release:, and podman:,
docker:, docker-archive:, oci-archive:, oci-dir: for local images.

Several targets are scanned and reported together. --as product@version saves
them as that release, for parts no images setting describes: a clean clone as
its source, registry images, files, local images and SBOMs.

On a terminal the findings are printed as a table. Otherwise, as in CI, they
are printed as TSV on stdout, progress and the result as logfmt on stderr, and
a Markdown summary is appended to $WAKE_SUMMARY and $GITHUB_STEP_SUMMARY.

--format html writes a page to read in a browser: on a terminal it is saved
under ~/.cache/vsec/reports and opened, otherwise it is written to stdout.`,
		Example: `  vsec scan                                  # the current directory
  vsec scan shop@v1.4.2                      # a release, from any directory
  vsec scan v1.4.2                           # a release, inside a clone of shop
  vsec scan ghcr.io/acme/shop:1.4.2          # one image from its registry
  vsec scan . ghcr.io/acme/shop:1.4.2 --as shop@1.4.2
  vsec scan shop@v1.4.2 --format html`,
	}
	addScan(cmd)
	return cmd
}

// addScan makes c scan its arguments as targets, with scan's flags. Both
// vsec scan and vsec without a command use it, so they cannot drift apart.
func addScan(c *cobra.Command) {
	var format, as string
	c.RunE = func(c *cobra.Command, args []string) error {
		if err := checkFormat(format); err != nil {
			return err
		}
		if len(args) == 0 {
			args = []string{"."}
		}
		return runScan(c.Context(), args, format, as)
	}
	addFormatFlag(c, &format)
	c.Flags().StringVar(&as, "as", "", "Save the targets as one release, product@version")
}

func runScan(ctx context.Context, inputs []string, format, as string) error {
	d := newDisplay()
	product, version := "", ""
	if as != "" {
		var ok bool
		if product, version, ok = target.SplitRelease(as); !ok {
			return fail(d, "Scan", fmt.Errorf("--as %q: name the release as product@version, such as shop@1.4.2", as))
		}
	}
	env, closeEnv, err := environment(ctx, d)
	if err != nil {
		return fail(d, "Scan", err)
	}
	defer closeEnv()
	targets := make([]target.Target, len(inputs))
	for i, input := range inputs {
		if targets[i], err = target.Detect(ctx, input, env.Cwd, scan.Lookup(env)); err != nil {
			return fail(d, "Scan", err)
		}
	}
	data, err := scan.OpenData(ctx, env)
	if err != nil {
		return fail(d, "Scan", err)
	}
	defer closeData(data)
	var out *scan.Outcome
	kind := targets[0].Kind.String()
	switch {
	case as != "":
		out, err = scan.SaveAs(ctx, env, data, targets, product, version)
		kind = "release"
	default:
		out, err = scan.RunAll(ctx, env, data, targets)
		if len(targets) > 1 {
			kind = "several"
		}
	}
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
	fields = append([]any{"target", out.Title, "kind", kind, "saved", out.Saved}, fields...)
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
	page.Kinds = out.Kinds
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
