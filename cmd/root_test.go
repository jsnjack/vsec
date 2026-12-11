package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestRootScansLikeScan(t *testing.T) {
	if !root.Runnable() {
		t.Fatal("vsec without a command should scan")
	}
	for _, args := range [][]string{nil, {"shop@v1.4.2"}, {"--format", "html", "ghcr.io/acme/shop:1.4.2"}} {
		if c, _, err := root.Find(args); err != nil || c != root {
			t.Errorf("vsec %v: Find = %v, %v; want the root command", args, c.Name(), err)
		}
	}
	if c, _, err := root.Find([]string{"report", "shop@v1.4.2"}); err != nil || c.Name() != "report" {
		t.Errorf("vsec report: Find = %v, %v; want the report command", c.Name(), err)
	}

	scan, _, err := root.Find([]string{"scan"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := flagNames(root.LocalNonPersistentFlags(), "version"), flagNames(scan.LocalNonPersistentFlags()); !slices.Equal(got, want) {
		t.Errorf("vsec flags = %v; want the flags of vsec scan, %v", got, want)
	}
}

func TestRootRefusesMistypedCommands(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir(filepath.Join(dir, "scans"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"."}, {"scans"}, {"shop@v1.4.2"}, {"v1.4.2"}, {"alpine"}} {
		if err := root.ValidateArgs(args); err != nil {
			t.Errorf("vsec %v: %v; want it scanned as a target", args, err)
		}
	}
	// The error names the command meant and nothing else: a bare word is
	// never a target, and no prefix makes one.
	for typo, meant := range map[string]string{"scna": "scan", "reprot": "report", "upd": "update", "rescna": "rescan"} {
		t.Run(typo, func(t *testing.T) {
			err := root.ValidateArgs([]string{typo})
			if err == nil || !strings.Contains(err.Error(), "unknown command") || !strings.Contains(err.Error(), "\t"+meant) {
				t.Fatalf("vsec %s: %v; want an unknown command error that names %s", typo, err, meant)
			}
			if strings.Contains(err.Error(), ":"+typo) {
				t.Errorf("vsec %s: %v; want no target form advised", typo, err)
			}
		})
	}
}

func flagNames(fs *pflag.FlagSet, skip ...string) []string {
	var names []string
	fs.VisitAll(func(f *pflag.Flag) {
		if !slices.Contains(skip, f.Name) {
			names = append(names, f.Name)
		}
	})
	return names
}
