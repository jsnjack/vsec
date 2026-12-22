package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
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
		Short: "Scan directories (default .), repositories at a ref, images or files",
		Long: `Scan targets and print their findings. vsec decides what a TARGET is by these
rules, in order, without config and without asking git or a registry:

  1. nothing                     the current directory
  2. podman:NAME, docker:NAME,   a local image
     oci-dir:PATH
  3. a path that exists          a directory, or a file read by its content:
                                 SBOM, binary, lockfile or image archive;
                                 / is the running system
  4. REPO@REF                    a git repository at a tag, branch or full
                                 commit, fetched into vsec's own cache
  5. REGISTRY/PATH*:TAG          every image whose repository matches and
                                 that has the tag
  6. REGISTRY/PATH:TAG           one image, from its registry
  7. anything else               an error

REPO is github.com/org/repo (fetched over SSH), git@host:org/repo.git, or an
https:// or ssh:// URL; only a URL names a port. vsec never reads or changes
other clones of it.

Saved: a clean clone and REPO@REF as the repository's commit, images by
digest. A directory with changes, local images, files and the host (/) are
printed only.
--as product@version saves all targets of the command as one release, which
vsec report shows: a clean clone or REPO@REF as its source, images, files.

On a terminal the findings are printed as a table. Otherwise, as in CI, they
are printed as TSV on stdout, progress and the result as logfmt on stderr, and
a Markdown summary is appended to $WAKE_SUMMARY and $GITHUB_STEP_SUMMARY.

--format json prints the fix plan, for scripts and coding agents:
  complete      false when a part could not be read; "failures" says which,
                or "warnings" for a base image
  counts        fixable, changes, no_fix_yet and open vulnerabilities
  fix           the changes, one per line, known exploited and most severe
                first: package, from, to, step (rebuild, patch, minor, major),
                found_in (the places and the files there), needed_by (the
                packages that need it, and whether they allow the version)
                and fixes (the vulnerabilities)
  no_fix_yet    the packages no change can fix yet, and what each waits_for
See vsec --help for how to work through it.

--html (or --format html) writes a page to read in a browser: on a terminal it
is saved under ~/.cache/vsec/reports and opened, otherwise it is written to
stdout. -o FILE also writes the findings to FILE, whatever stdout gets:
FILE.html as the page, FILE.json as the fix plan, FILE.tsv as TSV.

--fail-on fixable exits with status 1 while anything is fixable, or when a
base image could not be read, after
printing everything: a gate for CI.

--ecosystem rpm,go shows only those ecosystems (go includes go-stdlib) and
counts the open findings it left out; --fail-on counts only those too. It
changes the output only: the scan reads and saves everything. The HTML page keeps every row, filtered.`,
		Example: `  vsec scan                                         # the current directory
  vsec scan github.com/acme/shop@v1.4.2             # the repository at a tag
  vsec scan registry.example.com/shop/web:v1.4.2    # one image
  vsec scan 'registry.example.com/shop/*:v1.4.2'    # every image with the tag
  vsec scan github.com/acme/shop@v1.4.2 'registry.example.com/shop/*:v1.4.2' --as shop@v1.4.2
  vsec scan . 'registry.example.com/shop/*:v1.4.2' --as shop@v1.4.2   # in CI, in the checkout
  vsec scan registry.example.com/shop/web:v1.4.2 --ecosystem rpm      # OS packages only
  vsec scan registry.example.com/shop/web:v1.4.2 -o web.html          # the table, and the page in web.html
  vsec scan . --format json                         # what to fix here, for an agent or a script
  vsec scan /                                       # the running system`,
	}
	addScan(cmd)
	return cmd
}

// addScan makes c scan its arguments as targets, with scan's flags. Both
// vsec scan and vsec without a command use it, so they cannot drift apart.
func addScan(c *cobra.Command) {
	var flags outputFlags
	var as string
	var ecosystems []string
	c.RunE = func(c *cobra.Command, args []string) error {
		out, err := flags.resolve()
		if err != nil {
			return err
		}
		eco, err := ecosystemsOf(ecosystems)
		if err != nil {
			return err
		}
		if len(args) == 0 {
			args = []string{"."}
		}
		return runScan(c.Context(), args, out, as, eco)
	}
	addPlanFlags(c, &flags)
	c.Flags().StringVar(&as, "as", "", "Save the targets as one release, product@version")
	addEcosystemFlag(c, &ecosystems)
}

func runScan(ctx context.Context, inputs []string, o output, as string, ecosystems []string) error {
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
		if targets[i], err = target.Detect(input, env.Cwd); err != nil {
			return fail(d, "Scan", err)
		}
		if as != "" && targets[i].Kind == target.Host {
			return fail(d, "Scan", fmt.Errorf("--as cannot save the host (%s): it changes with every upgrade; scan it without --as", input))
		}
	}
	data, err := openData(ctx, env, d)
	if err != nil {
		return fail(d, "Scan", err)
	}
	defer closeData(data)
	if o.wants(formatHTML) {
		// The page answers a search for a vulnerability no row shows.
		data.Evidence = scan.KeepAll
	}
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
	shown, hidden := report.FilterEcosystems(out.Findings, ecosystems)
	header.Ecosystems, header.HiddenOpen = ecosystems, hidden
	header.Failures, header.Warnings, header.DataAsOf = out.Failures, out.Warnings, data.Snapshot.Time
	header.UnreadBases = out.UnreadBases
	for _, w := range out.Warnings {
		d.Warn(w, "")
	}
	for _, f := range out.Failures {
		d.Warn(f, "")
	}
	c := report.Count(shown)
	fields := countFields(c, header)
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
	if o.wants(formatHTML) && out.Saved {
		if page, err = savedPage(ctx, env, out); err != nil {
			return fail(d, "Scan", err)
		}
	}
	page.Kinds, page.Targets = out.Kinds, inputs
	page.Records, page.SetAside, page.Data, page.ThirdParty = out.Records, out.SetAside, data.Snapshot.Time, out.ThirdParty
	page.Describe = data.Grype.Enrich
	// A file of --output that could not be written fails the scan after
	// everything else is printed.
	perr := printFindings(d, header, out.Findings, shown, c, fields, len(out.Failures) > 0, o, name, page)
	if perr != nil && !errors.Is(perr, ErrReported) {
		return perr
	}
	// What to run next, for a person: CI has its command already.
	if d.Live() {
		for _, h := range out.Hints {
			fmt.Fprintln(os.Stderr, "→ "+h)
		}
	}
	header.Notes = append(append([]string{}, out.Failures...), out.Warnings...)
	if err := report.AppendSummary(header, shown); err != nil {
		slog.Warn("write CI summary", "error", err)
	}
	if perr != nil || len(out.Failures) > 0 {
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
// named after name; --format json the fix plan and --format tsv TSV, on a
// terminal too. The table, the plan and the TSV hold shown, the findings in the ecosystems of --ecosystem; the HTML
// page holds all of list and opens with those ecosystems selected. Each file
// of --output gets the same in the format its name gives; when one cannot be
// written, or --fail-on fixable is set and something is fixable or a base
// image is unread, printFindings
// still prints the findings and returns ErrReported.
func printFindings(d *display.Display, h report.Header, list, shown []findings.Finding, c report.Counts, fields []any, failed bool, out output, name string, page report.Page) error {
	interactive := display.Interactive(stdout)
	saved := saveFiles(d, out.files, !interactive, func(format string, w io.Writer) error {
		switch format {
		case formatHTML:
			return report.HTML(w, h, list, page)
		case formatJSON:
			return report.JSON(w, h, shown)
		}
		return report.TSV(w, shown)
	})
	gate := ""
	if out.failOnFixable {
		var why []string
		if c.Fixable > 0 {
			why = append(why, fmt.Sprintf("%d fixable by %s", c.Fixable, display.Plural(c.Changes, "changes")))
		}
		if len(h.UnreadBases) > 0 {
			why = append(why, unreadText(h.UnreadBases))
		}
		gate = gateText("fixable", why)
	}
	if err := printMain(d, h, list, shown, c, fields, failed, !allSaved(saved), gate, out.format, name, page); err != nil {
		return err
	}
	if interactive {
		if err := listSaved(saved); err != nil {
			return err
		}
	}
	if !allSaved(saved) || gate != "" {
		return ErrReported
	}
	return nil
}

// printMain prints the findings to stdout in the format of --format, as
// printFindings describes.
func printMain(d *display.Display, h report.Header, list, shown []findings.Finding, c report.Counts, fields []any, failed, unsaved bool, gate, format, name string, page report.Page) error {
	if format == formatHTML && display.Interactive(stdout) {
		closeDisplay(d)
		if err := writeHTML(h, list, page, name, failed); err != nil {
			return err
		}
		if gate != "" {
			writeStderr(display.Failed, gate)
		}
		return nil
	}
	if format == "" && display.Interactive(stdout) {
		closeDisplay(d)
		if err := report.Terminal(stdout, display.ColorFor(stdout), display.Width(stdout), h, shown); err != nil {
			return err
		}
		if failed {
			writeStderr(display.Failed, "some parts could not be read; see the failed lines above")
		}
		if gate != "" {
			writeStderr(display.Failed, gate)
		}
		return nil
	}
	mark, text := resultMark(c), resultText(c, h)
	switch {
	case failed:
		mark, text = display.Failed, text+" · some parts could not be read"
	case unsaved:
		mark, text = display.Failed, text+" · "+unsavedText
	case gate != "":
		mark, text = display.Failed, text+" · "+gate
	}
	if gate != "" {
		fields = append(fields, "error", gate)
	}
	finish(d, mark, text, fields...)
	switch format {
	case formatHTML:
		return report.HTML(stdout, h, list, page)
	case formatJSON:
		return report.JSON(stdout, h, shown)
	}
	return report.TSV(stdout, shown)
}

// gateText is the error of --fail-on flag for the reasons why, or "" without any.
func gateText(flag string, why []string) string {
	if len(why) == 0 {
		return ""
	}
	return "--fail-on " + flag + ": " + strings.Join(why, "; ")
}

// unreadText says which base images are missing from the findings.
func unreadText(refs []string) string {
	return "could not read " + display.Plural(len(refs), "base images") + ": " + strings.Join(refs, ", ")
}

// writeStderr prints a result line after a table on stdout.
func writeStderr(mark display.Mark, text string) {
	if _, err := fmt.Fprintf(stderr, "  %s %s\n", mark, text); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "write result", "error", err)
	}
}

// countFields are the counts of the logfmt result line, and the ecosystems
// --ecosystem showed with the open vulnerabilities it left out.
func countFields(c report.Counts, h report.Header) []any {
	fields := []any{"open", c.Open, "fixable", c.Fixable, "changes", c.Changes, "no_fix_yet", c.NoFixYet}
	for s := findings.Critical; s >= findings.Unknown; s-- {
		fields = append(fields, strings.ToLower(s.String()), c.BySeverity[s])
	}
	fields = append(fields, "found", c.Found, "locations", c.Locations, "kev", c.KEV, "not_shipped", c.NotShipped, "not_used", c.NotUsed, "not_present", c.NotPresent, "rejected", c.Rejected)
	if len(h.Ecosystems) > 0 {
		fields = append(fields, "ecosystems", strings.Join(h.Ecosystems, ","), "hidden_open", h.HiddenOpen)
	}
	return fields
}

// resultText is the result line without a terminal: the fixable
// vulnerabilities, the open ones by severity, where they were found, and
// those --ecosystem left out.
func resultText(c report.Counts, h report.Header) string {
	var parts []string
	for s := findings.Critical; s >= findings.Unknown; s-- {
		if n := c.BySeverity[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(s.String())))
		}
	}
	text := display.Plural(c.Open, "open vulnerabilities")
	if len(parts) > 0 {
		text += ": " + strings.Join(parts, ", ")
	}
	if t := report.WhereText(h, c); t != "" {
		text += " · " + t
	}
	if c.Open > 0 {
		text = report.FixableText(c) + " · " + text
	}
	if t := report.HiddenText(h); t != "" {
		text += " · " + t
	}
	return text
}

// resultMark is the mark of a result without failures: a warning while any
// vulnerability is fixable, the number to keep at 0; open ones with no fix
// yet do not make one.
func resultMark(c report.Counts) display.Mark {
	if c.Fixable > 0 {
		return display.Warning
	}
	return display.OK
}
