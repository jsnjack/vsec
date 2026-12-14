package cmd

import (
	"context"
	"fmt"
	"io"
	"maps"
	"path"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/target"

	"github.com/spf13/cobra"
)

func diffCommand() *cobra.Command {
	var flags outputFlags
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
logfmt on stderr. --format tsv prints TSV on a terminal too. --html (or
--format html) writes the HTML report of the comparison: on a terminal it is
saved in the cache directory and opened in the browser, otherwise written to
stdout. -o FILE also writes the comparison to FILE, whatever stdout gets:
FILE.html as the page, FILE.tsv as TSV.`,
		Example: `  vsec diff 'registry.example.com/shop/*:v1.4.1' 'registry.example.com/shop/*:v1.4.2'
  vsec diff github.com/acme/shop@v1.4.1 github.com/acme/shop@v1.4.2
  vsec diff github.com/acme/shop@main .              # the working copy against main
  vsec diff --html 'registry.example.com/shop/*:v1.4.1' 'registry.example.com/shop/*:v1.4.2'`,
		Args: cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			out, err := flags.resolve()
			if err != nil {
				return err
			}
			return runDiff(c.Context(), args[0], args[1], out)
		},
	}
	addOutputFlags(cmd, &flags)
	return cmd
}

func runDiff(ctx context.Context, inputA, inputB string, o output) error {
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
		announceSide(d, "AB"[i:i+1], t.Input)
		if outs[i], err = scan.Run(ctx, env, data, t); err != nil {
			return fail(d, "Diff", err)
		}
	}
	diff := report.Diff{A: outs[0].Header(nil), B: outs[1].Header(nil), Matched: scan.MatchedText(data.Snapshot, outs[1].Matched)}
	diff.A.Title, diff.B.Title = cmpTitle(outs[0], targets[0]), cmpTitle(outs[1], targets[1])
	diff.Changes = report.Compare(outs[0].Findings, outs[1].Findings, outs[0].Versions, outs[1].Versions)
	return printDiff(d, diff, outs, targets, data.Snapshot.Time, o)
}

// announceSide names the side about to be scanned above its task lines, on
// a terminal. Without one every stderr line starts with its status, and the
// result line names both sides.
func announceSide(d *display.Display, side, input string) {
	if d.Live() {
		d.Println(fmt.Sprintf("  %s  %s", side, input))
	}
}

// printDiff prints a comparison, with the warnings and failures of both
// sides: a table on a terminal, TSV otherwise, or the HTML page, and writes
// the files of --output. It returns ErrReported when a side could not be read
// completely or a file could not be written.
func printDiff(d *display.Display, diff report.Diff, outs [2]*scan.Outcome, targets [2]target.Target, snapshot time.Time, o output) error {
	var failures []string
	for i, out := range outs {
		for _, w := range out.Warnings {
			d.Warn(w, "")
		}
		for _, f := range out.Failures {
			d.Warn(f, "")
		}
		failures = append(failures, out.Failures...)
		notes := append(append([]string{}, out.Failures...), out.Warnings...)
		if i == 0 {
			diff.A.Notes = sideNotes("A", notes)
		} else {
			diff.B.Notes = sideNotes("B", notes)
		}
	}
	kinds := map[string]string{}
	for _, out := range outs {
		maps.Copy(kinds, out.Kinds)
	}
	page := report.Page{Generated: time.Now(), Version: Version, Policy: outs[1].Policy, Kinds: kinds, Targets: []string{targets[0].Input, targets[1].Input}}
	write := func(format string, w io.Writer) error {
		if format == formatHTML {
			return report.DiffHTML(w, diff, outs[0].Findings, outs[1].Findings, page)
		}
		return report.DiffTSV(w, diff)
	}
	interactive := display.Interactive(stdout)
	saved := saveFiles(d, o.files, !interactive, write)
	if err := printDiffMain(d, diff, outs, targets, snapshot, o.format, failures, !allSaved(saved), write); err != nil {
		return err
	}
	if interactive {
		if err := listSaved(saved); err != nil {
			return err
		}
	}
	if len(failures) > 0 || !allSaved(saved) {
		return ErrReported
	}
	return nil
}

// printDiffMain prints a comparison to stdout in the format of --format, as
// printDiff describes.
func printDiffMain(d *display.Display, diff report.Diff, outs [2]*scan.Outcome, targets [2]target.Target, snapshot time.Time, format string, failures []string, unsaved bool, write func(string, io.Writer) error) error {
	fixed, added, open := diff.Count()
	mark, text := display.OK, report.DiffText(diff)
	switch {
	case len(failures) > 0:
		mark, text = display.Failed, text+" · some parts could not be read"
	case added > 0:
		mark = display.Warning
	}
	interactive := display.Interactive(stdout)
	if format == formatHTML && interactive {
		closeDisplay(d)
		path, err := savePage("diff-"+pageName(outs[0], targets[0])+"-"+pageName(outs[1], targets[1]), func(w io.Writer) error { return write(formatHTML, w) })
		if err != nil {
			return err
		}
		if len(failures) > 0 {
			text += "; see the failed lines above"
		}
		writeStderr(mark, text)
		return showPage(path)
	}
	if format == "" && interactive {
		closeDisplay(d)
		if err := report.DiffTerminal(stdout, display.ColorFor(stdout), display.Width(stdout), diff); err != nil {
			return err
		}
		if len(failures) > 0 {
			writeStderr(display.Failed, "some parts could not be read; see the failed lines above")
		}
		return nil
	}
	if unsaved && len(failures) == 0 {
		mark, text = display.Failed, text+" · "+unsavedText
	}
	finish(d, mark, text, "a", diff.A.Title, "b", diff.B.Title, "fixed", fixed, "new", added, "still_open", open,
		"snapshot", snapshot, "failures", len(failures))
	if format == formatHTML {
		return write(formatHTML, stdout)
	}
	return write(formatTSV, stdout)
}

// cmpTitle names one side of a comparison as it was given, so the two sides
// read alike: a scan's own title can be a product and tag.
func cmpTitle(out *scan.Outcome, t target.Target) string {
	if t.Kind == target.Directory {
		return out.Title
	}
	return t.Input
}

// sideNotes names the side each warning and failure of a comparison is about.
func sideNotes(side string, notes []string) []string {
	out := make([]string, len(notes))
	for i, n := range notes {
		out[i] = side + ": " + n
	}
	return out
}

// pageName names one side in the file name of a comparison's page: the
// image pattern's tag or the repository's ref, v1.4.1 for
// 'images.example.com/shop/*-production:v1.4.1'.
func pageName(out *scan.Outcome, t target.Target) string {
	name := cmpTitle(out, t)
	if i := strings.LastIndexAny(name, ":@"); i >= 0 && !strings.Contains(name[i:], "/") {
		return name[i+1:]
	}
	return path.Base(name)
}
