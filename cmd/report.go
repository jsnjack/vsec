package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/store"
	"github.com/jsnjack/vsec/internal/target"

	"github.com/spf13/cobra"
)

func reportCommand() *cobra.Command {
	var flags outputFlags
	var ecosystems []string
	cmd := &cobra.Command{
		Use:   "report <product>@<release>",
		Short: "Print the open findings of a saved release",
		Long: `Print the open findings of a saved release from the findings history, as of
the last scan or rescan. Run vsec rescan first for the newest data. The
release is named as in vsec scan, product@release; "report product release"
works too.

On a terminal the findings are printed as a table; otherwise as TSV on stdout,
with a Markdown summary appended to $WAKE_SUMMARY and $GITHUB_STEP_SUMMARY.

--html (or --format html) writes a page to read in a browser: on a terminal it
is saved under ~/.cache/vsec/reports and opened, otherwise it is written to
stdout. -o FILE also writes the findings to FILE, whatever stdout gets:
FILE.html as the page, FILE.json as the fix plan, FILE.tsv as TSV.

--format json prints the fix plan and --fail-on fixable exits with status 1
while anything is fixable, as in vsec scan --help.

--ecosystem rpm,go shows only those ecosystems (go includes go-stdlib) and
counts the open findings it left out. The HTML page keeps every row, filtered.`,
		Example: `  vsec report shop@v1.4.2
  vsec report shop@v1.4.2 --html
  vsec report shop@v1.4.2 -o shop-v1.4.2.html -o shop-v1.4.2.tsv
  vsec report shop@v1.4.2 --ecosystem go,python`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(c *cobra.Command, args []string) error {
			out, err := flags.resolve()
			if err != nil {
				return err
			}
			eco, err := ecosystemsOf(ecosystems)
			if err != nil {
				return err
			}
			ctx := c.Context()
			product, release, err := releaseArgs(args)
			if err != nil {
				return err
			}
			dbPath, err := store.DefaultPath()
			if err != nil {
				return err
			}
			st, err := store.OpenWith(ctx, dbPath, store.Options{Notify: func(line string) {
				if _, err := fmt.Fprintln(os.Stderr, line); err != nil {
					slog.Debug("write message", "error", err)
				}
			}})
			if err != nil {
				return err
			}
			defer closeStore(st)
			r, err := st.Release(ctx, product, release)
			if err != nil {
				return err
			}
			if r == nil {
				return datasync.WithFix(fmt.Errorf("release %s %s is not saved", product, release), "save it with --as: vsec scan REPO@"+release+" 'REGISTRY/PATH/*:"+release+"' --as "+product+"@"+release)
			}
			ids := make([]string, 0, len(r.Inventories))
			images, artifacts := 0, 0
			for name, id := range r.Inventories {
				ids = append(ids, id)
				switch {
				case strings.HasPrefix(id, inventory.KindArtifact+":"):
					artifacts++
				case name != "source":
					images++
				}
			}
			sort.Strings(ids)
			hist, err := st.ReleaseFindings(ctx, r)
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
			var details []string
			if r.Commit != "" {
				details = append(details, "commit "+r.Commit[:min(7, len(r.Commit))])
			}
			details = append(details, display.Plural(images, "images"))
			if artifacts > 0 {
				details = append(details, display.Plural(artifacts, "artifacts"))
			}
			details = append(details, "scanned "+r.Scanned.UTC().Format(time.DateOnly))
			if !oldest.IsZero() {
				// These findings are the ones stored at the last match, not
				// matched again now as a scan's are.
				details = append(details, "stored findings, last matched "+oldest.UTC().Format(time.DateOnly+" 15:04 UTC"))
			}
			if never > 0 {
				details = append(details, display.Plural(never, "inventories")+" never matched")
			}
			shown, hidden := report.FilterEcosystems(list, eco)
			h := report.Header{Title: product + " " + release, Details: details, Unit: "locations", Ecosystems: eco, HiddenOpen: hidden, DataAsOf: oldest}
			// What the release read comes from its saved inventories; without
			// them the report still lists the findings.
			if s, err := scan.ReleaseScannedOf(ctx, inventory.NewArchive(settings.Archive), r); err != nil {
				slog.Warn("read the saved inventories for the Scanned section", "error", err)
			} else {
				h.Roots, h.Files, h.Packages = s.Roots, s.Files, s.Packages
			}
			page := report.Page{}
			if out.wants(formatHTML) {
				if page, err = releasePage(ctx, st, hist, r); err != nil {
					return err
				}
			}
			counts := report.Count(shown)
			fields := append([]any{"product", product, "release", release, "commit", r.Commit, "images", images, "artifacts", artifacts}, countFields(counts, h)...)
			if !oldest.IsZero() {
				fields = append(fields, "matched", oldest)
			}
			// As vsec scan prints the same release: result=warning with open findings.
			// A file of --output that could not be written fails the report
			// after the summary is written.
			perr := printFindings(newDisplay(), h, list, shown, counts, fields, false, out, product+"-"+release, page)
			if perr != nil && !errors.Is(perr, ErrReported) {
				return perr
			}
			if err := report.AppendSummary(h, shown); err != nil {
				slog.Warn("write CI summary", "error", err)
			}
			return perr
		},
	}
	addPlanFlags(cmd, &flags)
	addEcosystemFlag(cmd, &ecosystems)
	return cmd
}

// releaseArgs reads a release as product@release, or as product and release.
func releaseArgs(args []string) (product, release string, err error) {
	if len(args) == 2 {
		return args[0], args[1], nil
	}
	product, release, ok := target.SplitRelease(args[0])
	if !ok {
		return "", "", fmt.Errorf("%q is not a release: name it as product@release, such as shop@v1.4.2", args[0])
	}
	return product, release, nil
}

// releasePage gives the HTML report of a saved release, with the [priority]
// settings the release scan used.
func releasePage(ctx context.Context, st *store.Store, hist []store.History, r *store.Release) (report.Page, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return report.Page{}, fmt.Errorf("find current directory: %w", err)
	}
	cache, err := store.CacheDir()
	if err != nil {
		return report.Page{}, err
	}
	policy, err := scan.ReleasePolicyOf(ctx, settings, cache, cwd, r)
	if err != nil {
		return report.Page{}, err
	}
	return htmlPage(ctx, st, hist, policy)
}

// htmlPage gives the HTML report of saved findings when each was first seen,
// and the priority settings to rate them with.
func htmlPage(ctx context.Context, st *store.Store, hist []store.History, policy findings.Policy) (report.Page, error) {
	page := report.Page{Generated: time.Now(), Version: Version, FirstSeen: map[string]time.Time{}, Policy: policy}
	snapshots := map[int64]time.Time{}
	for _, h := range hist {
		t, ok := snapshots[h.FirstSeen]
		if !ok {
			snap, err := st.Snapshot(ctx, h.FirstSeen)
			if err != nil {
				return page, err
			}
			t = snap.Time
			snapshots[h.FirstSeen] = t
		}
		page.FirstSeen[h.Key()] = t
	}
	return page, nil
}
