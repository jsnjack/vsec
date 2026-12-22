package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/target"

	"github.com/spf13/cobra"
)

func diffCommand() *cobra.Command {
	var flags outputFlags
	var base string
	cmd := &cobra.Command{
		Use:   "diff A B | --base REF [B]",
		Short: "Compare the vulnerabilities of two targets",
		Long: `Scan two targets and print the vulnerabilities B fixed, those it added and
those still open. A and B are any targets vsec scan takes, such as two tags of
an image pattern, two repository tags, or a directory and an image.

--base REF compares a branch with the commit where it left REF, as a pull
request does: B is a directory of a clone, the current one when left out, and
A is the merge base of its HEAD and REF, found in that clone as it is (git
fetch first). Changes REF gained since are not B's, so they are not counted.
A is scanned as REPO@COMMIT of the clone's origin and saved as that commit,
but read from the clone, which needs no network or login.

Both are matched now against the same, newest vulnerability data, so every
difference is in what the targets contain, not in what was known when each
was scanned. A repository compared with a directory is read as the directory
is, with the base images its Containerfiles pull. Findings are never stored: an SBOM saved by an earlier scan is
read from the archive, and anything else is read now.

A vulnerability is matched by its id and package, whatever the package's
version: an upgrade that still has it leaves it open, with both versions.

On a terminal the comparison is printed as a table. Otherwise, as in CI, it
is printed as TSV on stdout, one row per vulnerability, with the result as
logfmt on stderr, and a Markdown summary is appended to $WAKE_SUMMARY and
$GITHUB_STEP_SUMMARY. --format tsv prints TSV on a terminal too. --html (or
--format html) writes the HTML report of the comparison: on a terminal it is
saved in the cache directory and opened in the browser, otherwise written to
stdout. -o FILE also writes the comparison to FILE, whatever stdout gets:
FILE.html as the page, FILE.tsv as TSV.

The exit status is 0 also when B added vulnerabilities; --fail-on new makes
it 1 then, as a check on a pull request needs, and also when a base image of
either side could not be read, or B newly takes one from a variable without a
default, because the comparison then misses its vulnerabilities.`,
		Example: `  vsec diff --base main                              # this branch against where it left main
  vsec diff --base origin/main --fail-on new         # in CI: fail when the branch adds one
  vsec diff 'registry.example.com/shop/*:v1.4.1' 'registry.example.com/shop/*:v1.4.2'
  vsec diff github.com/acme/shop@v1.4.1 github.com/acme/shop@v1.4.2
  vsec diff github.com/acme/shop@main .              # the working copy against main as it is now
  vsec diff --html 'registry.example.com/shop/*:v1.4.1' 'registry.example.com/shop/*:v1.4.2'`,
		Args: func(_ *cobra.Command, args []string) error {
			switch {
			case base != "" && len(args) > 1:
				return fmt.Errorf("--base takes one target, B, or none for the current directory: A is where B's branch left %s", base)
			case base == "" && len(args) != 2:
				return errors.New("diff takes two targets, A and B, or --base REF to compare this branch with where it left REF, such as vsec diff --base main")
			}
			return nil
		},
		RunE: func(c *cobra.Command, args []string) error {
			out, err := flags.resolve()
			if err != nil {
				return err
			}
			return runDiff(c.Context(), args, base, out)
		},
	}
	addOutputFlags(cmd, &flags)
	cmd.Flags().StringVar(&base, "base", "", "Compare B with the commit where its branch left `REF`, a branch, tag or commit of B's clone, as a pull request does")
	cmd.Flags().StringVar(&flags.failOn, "fail-on", "", "Exit with status 1 when B adds a vulnerability or a base image could not be read: `new`, the only value")
	return cmd
}

// runDiff compares the targets of args: A and B, or with base B alone, "."
// when left out, against the merge base of its branch and base.
func runDiff(ctx context.Context, args []string, base string, o output) error {
	d := newDisplay()
	env, closeEnv, err := environment(ctx, d)
	if err != nil {
		return fail(d, "Diff", err)
	}
	defer closeEnv()
	var targets [2]target.Target
	if base == "" {
		for i, input := range args {
			if targets[i], err = target.Detect(input, env.Cwd); err != nil {
				return fail(d, "Diff", err)
			}
		}
	} else {
		input := "."
		if len(args) == 1 {
			input = args[0]
		}
		if targets[1], err = target.Detect(input, env.Cwd); err != nil {
			return fail(d, "Diff", err)
		}
		if targets[1].Kind != target.Directory {
			return fail(d, "Diff", datasync.WithFix(fmt.Errorf("--base %s finds A in B's clone, and %s is a %s, not a directory", base, input, targets[1].Kind),
				"run it in a clone of the branch, or name both sides: vsec diff A B"))
		}
		if targets[0], err = scan.MergeBase(ctx, targets[1].Input, base); err != nil {
			return fail(d, "Diff", err)
		}
	}
	data, err := openData(ctx, env, d)
	if err != nil {
		return fail(d, "Diff", err)
	}
	defer closeData(data)
	// The sides are scanned one after the other: both name their images
	// alike, and their lines would mix.
	sides := scan.NewComparison(targets[0], targets[1])
	var outs [2]*scan.Outcome
	for i, t := range targets {
		announceSide(d, "AB"[i:i+1], t.Input)
		if outs[i], err = sides.Run(ctx, env, data, t); err != nil {
			return fail(d, "Diff", err)
		}
	}
	diff := report.Diff{A: outs[0].Header(nil), B: outs[1].Header(nil), Matched: scan.MatchedText(data.Snapshot, outs[1].Matched)}
	diff.A.Title, diff.B.Title = cmpTitle(outs[0], targets[0]), cmpTitle(outs[1], targets[1])
	names := [2]string{pageName(outs[0], targets[0]), pageName(outs[1], targets[1])}
	if base != "" {
		diff.A.Details = append([]string{"merge base of B and " + base}, diff.A.Details...)
		names[0] = path.Base(base)
	}
	diff.Changes = report.Compare(outs[0].Findings, outs[1].Findings, outs[0].Versions, outs[1].Versions)
	return printDiff(d, diff, outs, targets, names, data.Snapshot.Time, o)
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
// sides: a table on a terminal, TSV otherwise, or the HTML page, writes the
// files of --output, and appends the CI summary. names name the sides in the
// page's file name. It returns ErrReported when a side could not be read
// completely, a file could not be written, or --fail-on new is set and B
// added a vulnerability or a base image of either side is unread, which hides
// what B added.
func printDiff(d *display.Display, diff report.Diff, outs [2]*scan.Outcome, targets [2]target.Target, names [2]string, snapshot time.Time, o output) error {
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
	unread := unreadBases(outs)
	gate := ""
	if o.failOnNew {
		var why []string
		if _, added, _ := diff.Count(); added > 0 {
			why = append(why, "B adds "+display.Plural(added, "vulnerabilities"))
		}
		if len(unread) > 0 {
			why = append(why, unreadText(unread))
		}
		gate = gateText("new", why)
	}
	perr := printDiffMain(d, diff, names, snapshot, o.format, failures, unread, !allSaved(saved), gate, write)
	// The summary is written also when the page or a file could not be,
	// so the job's summary says what was compared.
	if err := report.AppendDiffSummary(diff); err != nil {
		slog.Warn("write CI summary", "error", err)
	}
	if perr != nil {
		return perr
	}
	if interactive {
		if err := listSaved(saved); err != nil {
			return err
		}
	}
	if len(failures) > 0 || !allSaved(saved) || gate != "" {
		return ErrReported
	}
	return nil
}

// unreadBases names the base images that could not be read on either side,
// each once, and those B takes from a variable without a default in more files
// than A does. One that A has too is left out: a build argument that is always
// given would otherwise fail every check of its repository.
func unreadBases(outs [2]*scan.Outcome) []string {
	refs := slices.Concat(outs[0].UnreadBases, outs[1].UnreadBases)
	uses := map[string]int{}
	for _, ref := range outs[0].UnresolvedBases {
		uses[ref]++
	}
	for _, ref := range outs[1].UnresolvedBases {
		if uses[ref]--; uses[ref] < 0 {
			refs = append(refs, ref+" (a variable without a default)")
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs)
}

// printDiffMain prints a comparison to stdout in the format of --format, as
// printDiff describes.
func printDiffMain(d *display.Display, diff report.Diff, names [2]string, snapshot time.Time, format string, failures, unread []string, unsaved bool, gate string, write func(string, io.Writer) error) error {
	fixed, added, open := diff.Count()
	mark, text := display.OK, report.DiffText(diff)
	switch {
	case len(failures) > 0:
		mark, text = display.Failed, text+" · some parts could not be read"
	case gate != "":
		mark, text = display.Failed, text+" · "+gate
	case len(unread) > 0:
		mark, text = display.Warning, text+" · "+unreadText(unread)
	case added > 0:
		mark = display.Warning
	}
	interactive := display.Interactive(stdout)
	if format == formatHTML && interactive {
		closeDisplay(d)
		path, err := savePage("diff-"+names[0]+"-"+names[1], func(w io.Writer) error { return write(formatHTML, w) })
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
		if gate != "" {
			writeStderr(display.Failed, gate)
		} else if len(unread) > 0 {
			writeStderr(display.Warning, unreadText(unread))
		}
		return nil
	}
	if unsaved && len(failures) == 0 {
		mark, text = display.Failed, text+" · "+unsavedText
	}
	fields := []any{"a", diff.A.Title, "b", diff.B.Title, "fixed", fixed, "new", added, "still_open", open,
		"snapshot", snapshot, "unread_bases", len(unread), "failures", len(failures)}
	if gate != "" {
		fields = append(fields, "error", gate)
	}
	finish(d, mark, text, fields...)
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
