package cmd

import (
	"context"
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
	var format string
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

--format html writes a page to read in a browser: on a terminal it is saved
under ~/.cache/vsec/reports and opened, otherwise it is written to stdout.

--ecosystem rpm,go shows only those ecosystems (go includes go-stdlib) and
counts the open findings it left out. The HTML page keeps every row, filtered.`,
		Example: `  vsec report shop@v1.4.2
  vsec report shop@v1.4.2 --format html
  vsec report shop@v1.4.2 --ecosystem go,python`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(c *cobra.Command, args []string) error {
			if err := checkFormat(format); err != nil {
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
			h := report.Header{Title: product + " " + release, Details: details, Unit: "locations", Ecosystems: eco, HiddenOpen: hidden}
			// What the release read comes from its saved inventories; without
			// them the report still lists the findings.
			if h.Roots, h.Files, err = scan.ReleaseScanned(ctx, inventory.NewArchive(settings.Archive), ids); err != nil {
				slog.Warn("read the saved inventories for the Scanned section", "error", err)
			}
			switch {
			case format == formatHTML && display.Interactive(stdout):
				page, err := releasePage(ctx, st, hist, product, r.Commit)
				if err != nil {
					return err
				}
				if err := writeHTML(h, list, page, product+"-"+release, false); err != nil {
					return err
				}
			case format == "" && display.Interactive(stdout):
				if err := report.Terminal(stdout, display.ColorFor(stdout), display.Width(stdout), h, shown); err != nil {
					return err
				}
			default:
				c := report.Count(shown)
				fields := append([]any{"product", product, "release", release, "commit", r.Commit, "images", images, "artifacts", artifacts}, countFields(c, h)...)
				if !oldest.IsZero() {
					fields = append(fields, "matched", oldest)
				}
				if _, err := fmt.Fprintln(stderr, "result=ok "+display.Logfmt(fields...)); err != nil {
					return fmt.Errorf("write result: %w", err)
				}
				if format == formatHTML {
					page, err := releasePage(ctx, st, hist, product, r.Commit)
					if err != nil {
						return err
					}
					if err := report.HTML(stdout, h, list, page); err != nil {
						return err
					}
				} else if err := report.TSV(stdout, shown); err != nil {
					return err
				}
			}
			if err := report.AppendSummary(h, shown); err != nil {
				slog.Warn("write CI summary", "error", err)
			}
			return nil
		},
	}
	addFormatFlag(cmd, &format)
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
// settings the release scan would read.
func releasePage(ctx context.Context, st *store.Store, hist []store.History, product, commit string) (report.Page, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return report.Page{}, fmt.Errorf("find current directory: %w", err)
	}
	cache, err := store.CacheDir()
	if err != nil {
		return report.Page{}, err
	}
	policy, err := scan.ReleasePolicy(ctx, settings, cache, cwd, product, commit)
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
