package cmd

import (
	"context"
	"fmt"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/target"

	"github.com/spf13/cobra"
)

func diffCommand() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "diff A B",
		Short: "Compare the vulnerabilities of two targets",
		Long: `Scan two targets and print the vulnerabilities B fixed, those it added and
those still open. A and B are any targets vsec scan takes, such as two tags of
an image pattern, two repository tags, or a directory and an image.

Both are matched now against the same, newest vulnerability data, so every
difference is in what the targets contain, not in what was known when each
was scanned. Findings are never stored: an SBOM saved by an earlier scan is
read from the archive, and anything else is read now.

A vulnerability is matched by its id and package, whatever the package's
version: an upgrade that still has it leaves it open, with both versions.

On a terminal the comparison is printed as a table. Otherwise, as in CI, it
is printed as TSV on stdout, one row per vulnerability, with the result as
logfmt on stderr. --format tsv prints TSV on a terminal too.`,
		Example: `  vsec diff 'registry.example.com/shop/*:v1.4.1' 'registry.example.com/shop/*:v1.4.2'
  vsec diff github.com/acme/shop@v1.4.1 github.com/acme/shop@v1.4.2
  vsec diff github.com/acme/shop@main .              # the working copy against main`,
		Args: cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			if format != "" && format != formatTSV {
				return fmt.Errorf("unknown --format %q: diff prints a table or tsv", format)
			}
			return runDiff(c.Context(), args[0], args[1], format)
		},
	}
	cmd.Flags().StringVar(&format, "format", "", "Output format: tsv; default: a table on a terminal, TSV otherwise")
	return cmd
}

func runDiff(ctx context.Context, inputA, inputB, format string) error {
	d := newDisplay()
	env, closeEnv, err := environment(ctx, d)
	if err != nil {
		return fail(d, "Diff", err)
	}
	defer closeEnv()
	var targets [2]target.Target
	for i, input := range []string{inputA, inputB} {
		if targets[i], err = target.Detect(input, env.Cwd); err != nil {
			return fail(d, "Diff", err)
		}
	}
	data, err := scan.OpenData(ctx, env)
	if err != nil {
		return fail(d, "Diff", err)
	}
	defer closeData(data)
	// The sides are scanned one after the other: both name their images
	// alike, and their lines would mix.
	var outs [2]*scan.Outcome
	for i, t := range targets {
		d.Println(fmt.Sprintf("  %s  %s", "AB"[i:i+1], t.Input))
		if outs[i], err = scan.Run(ctx, env, data, t); err != nil {
			return fail(d, "Diff", err)
		}
	}
	diff := report.Diff{A: outs[0].Header(nil), B: outs[1].Header(nil), Matched: scan.MatchedText(data.Snapshot, outs[1].Matched)}
	diff.A.Title, diff.B.Title = cmpTitle(outs[0], targets[0]), cmpTitle(outs[1], targets[1])
	diff.Changes = report.Compare(outs[0].Findings, outs[1].Findings, outs[0].Versions, outs[1].Versions)
	var failures []string
	for _, out := range outs {
		for _, w := range out.Warnings {
			d.Warn(w, "")
		}
		for _, f := range out.Failures {
			d.Warn(f, "")
		}
		failures = append(failures, out.Failures...)
	}
	fixed, added, open := diff.Count()
	if format == "" && display.Interactive(stdout) {
		closeDisplay(d)
		if err := report.DiffTerminal(stdout, display.ColorFor(stdout), display.Width(stdout), diff); err != nil {
			return err
		}
		if len(failures) > 0 {
			writeStderr(display.Failed, "some parts could not be read; see the failed lines above")
			return ErrReported
		}
		return nil
	}
	mark, text := display.OK, report.DiffText(diff)
	switch {
	case len(failures) > 0:
		mark, text = display.Failed, text+" · some parts could not be read"
	case added > 0:
		mark = display.Warning
	}
	finish(d, mark, text, "a", diff.A.Title, "b", diff.B.Title, "fixed", fixed, "new", added, "still_open", open,
		"snapshot", data.Snapshot.Time, "failures", len(failures))
	if err := report.DiffTSV(stdout, diff); err != nil {
		return err
	}
	if len(failures) > 0 {
		return ErrReported
	}
	return nil
}

// cmpTitle names one side of a comparison as it was given, so the two sides
// read alike: a scan's own title can be a product and tag.
func cmpTitle(out *scan.Outcome, t target.Target) string {
	if t.Kind == target.Directory {
		return out.Title
	}
	return t.Input
}
