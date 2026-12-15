package cmd

import (
	"context"
	"maps"
	"slices"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/target"

	"github.com/spf13/cobra"
)

func explainCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "explain ID [TARGET...]",
		Short: "Say whether a vulnerability affects targets, and why",
		Long: `Say whether one vulnerability affects each place the targets hold, and why,
from the same matching as vsec scan. ID is a CVE, GitHub advisory (GHSA), Go
(GO) or other id; its aliases count too. TARGET is any target vsec scan
takes, read as vsec scan reads it: an SBOM saved by an earlier scan comes from
the archive. Without a target, every saved inventory is matched, from the
archive alone, and the findings history is not changed.

For each package version that the vulnerability's records name, it gives a
verdict and the evidence behind it:

  open                        reported, as vsec scan reports it
  set aside                   in a record's range, but a rule kept it out of
                              the findings, with the rule
  not affected, not shipped,  reported, but it does not count, as in vsec scan
  not used
  outside the affected range  the record names the package, but the version
                              is not in its range: the fix, or a
                              distribution's backport, is in it

A place whose packages no record names is listed apart, and so is what the
data names elsewhere: the packages of other distributions and NVD's CPE
ranges, which scanners that compare upstream versions use.

On a terminal the answer is printed as text. Otherwise, as in CI, it is
printed as TSV on stdout, one row per package version and place, with the
result as logfmt on stderr. The exit status is 0 also when the vulnerability
is open.`,
		Example: `  vsec explain CVE-2026-12345 'registry.example.com/shop/*:v1.4.2'
  vsec explain GHSA-xxxx-xxxx-xxxx .                # the working copy
  vsec explain CVE-2026-12345                       # every saved inventory`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return runExplain(c.Context(), args[0], args[1:])
		},
	}
}

func runExplain(ctx context.Context, id string, inputs []string) error {
	d := newDisplay()
	env, closeEnv, err := environment(ctx, d)
	if err != nil {
		return fail(d, "Explain", err)
	}
	defer closeEnv()
	targets := make([]target.Target, len(inputs))
	for i, input := range inputs {
		if targets[i], err = target.Detect(input, env.Cwd); err != nil {
			return fail(d, "Explain", err)
		}
	}
	data, err := scan.OpenData(ctx, env)
	if err != nil {
		return fail(d, "Explain", err)
	}
	defer closeData(data)
	known, err := data.Lookup(ctx, id)
	if err != nil {
		return fail(d, "Explain", err)
	}
	data.Evidence = known.Keep
	var out *scan.Outcome
	if len(targets) == 0 {
		out, err = scan.Saved(ctx, env, data)
	} else {
		out, err = scan.RunAll(ctx, env, data, targets)
	}
	if err != nil {
		return fail(d, "Explain", err)
	}
	for _, w := range out.Warnings {
		d.Warn(w, "")
	}
	for _, f := range out.Failures {
		d.Warn(f, "")
	}
	e := explanation(known, out, data)
	mark, text := report.ExplainResult(e)
	if len(out.Failures) > 0 {
		mark, text = display.Failed, text+" · some parts could not be read"
	}
	if display.Interactive(stdout) {
		closeDisplay(d)
		if err := report.ExplainTerminal(stdout, display.ColorFor(stdout), display.Width(stdout), e); err != nil {
			return err
		}
		if len(out.Failures) > 0 {
			writeStderr(display.Failed, "some parts could not be read; see the failed lines above")
			return ErrReported
		}
		return nil
	}
	finish(d, mark, text, explainFields(e, out)...)
	if err := report.ExplainTSV(stdout, e); err != nil {
		return err
	}
	if len(out.Failures) > 0 {
		return ErrReported
	}
	return nil
}

// explanation gives the verdicts of a scan for the vulnerability known
// describes. Its severity and details are those of a finding of it, when the
// scan has one, as the report shows them.
func explanation(known *scan.Known, out *scan.Outcome, data *scan.Data) report.Explanation {
	places := slices.Sorted(maps.Keys(out.Kinds))
	answers, clear := report.Explain(known.Keep, places, out.Findings, out.Records, out.SetAside)
	described := known.Described
	for _, a := range answers {
		if a.Finding != nil && a.Finding.Severity != findings.Unknown {
			described = *a.Finding
			break
		}
	}
	return report.Explanation{
		ID: known.ID, IDs: known.IDs, Found: known.Found, Status: known.Status,
		Severity: described.Severity, RatedBy: described.SeverityFrom, Details: described.Details,
		Header: out.Header(data.Snapshot), Data: data.Snapshot.Time,
		Answers: answers, Clear: clear, Named: known.Named, ThirdParty: out.ThirdParty,
	}
}

// explainFields are the logfmt fields of the result line: how many places
// have each verdict.
func explainFields(e report.Explanation, out *scan.Outcome) []any {
	counts := report.PlaceCounts(e)
	return []any{"vulnerability", e.ID, "target", out.Title, "found", e.Found,
		"open", counts[report.VerdictOpen], "set_aside", counts[report.VerdictSetAside], "cannot_tell", counts[report.VerdictUndecided],
		"not_affected", counts[report.VerdictNotAffected] + counts[report.VerdictNotShipped] + counts[report.VerdictNotUsed],
		"fixed", counts[report.VerdictFixed], "not_named", counts[report.VerdictNotNamed],
		"third_party_rpms", len(e.ThirdParty), "failures", len(out.Failures), "snapshot", e.Data}
}
