package cmd

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/store"
)

func TestReleaseArgs(t *testing.T) {
	cases := []struct {
		args                 []string
		wantProduct, wantRel string
		wantErr              bool
	}{
		{[]string{"shop@v1.4.2"}, "shop", "v1.4.2", false},
		{[]string{"shop", "v1.4.2"}, "shop", "v1.4.2", false},
		{[]string{"shop"}, "", "", true},
		{[]string{"alpine@sha256:abc"}, "", "", true},
	}
	for _, c := range cases {
		product, release, err := releaseArgs(c.args)
		if (err != nil) != c.wantErr || product != c.wantProduct || release != c.wantRel {
			t.Errorf("releaseArgs(%v) = %q, %q, %v", c.args, product, release, err)
		}
	}
}

// vsec report marks its result line as vsec scan does for the same release:
// result=warning when it has open findings, which docs/ci.md says a CI
// check can look for.
func TestReportResult(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"} {
		t.Setenv(name, dir+"/"+strings.ToLower(name))
	}
	for _, name := range []string{"WAKE_SUMMARY", "GITHUB_STEP_SUMMARY"} {
		t.Setenv(name, "")
	}
	ctx := context.Background()
	path, err := store.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const inv = "image:sha256:aa"
	snap := &store.Snapshot{Time: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC), Version: "test"}
	open := findings.Finding{Inventory: inv, Location: "web", Ecosystem: "npm", Package: "ws", Version: "8.0.0", ID: "GHSA-w", Severity: findings.High, Shipped: true}
	err = st.SaveInventory(ctx, store.Inventory{ID: inv, Kind: "image", Digest: "sha256:aa", Created: snap.Time})
	if err == nil {
		err = st.SaveRelease(ctx, store.Release{Product: "shop", Release: "v1", Scanned: snap.Time, Inventories: map[string]string{"web": inv}})
	}
	if err == nil {
		err = st.RecordSnapshot(ctx, snap)
	}
	if err == nil {
		_, err = st.RecordFindings(ctx, inv, snap, []findings.Finding{open})
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	out, err := os.Create(dir + "/stdout.tsv")
	if err != nil {
		t.Fatal(err)
	}
	stdout = out
	defer func() { stdout = os.Stdout }()
	got := captureStderr(t, func() {
		root.SetArgs([]string{"report", "shop@v1"})
		defer root.SetArgs(nil)
		if err := root.ExecuteContext(ctx); err != nil {
			t.Errorf("vsec report: %v", err)
		}
	})
	// The open finding has no fix: nothing to fix is a pass.
	if !strings.Contains(got, "result=ok product=shop release=v1") || !strings.Contains(got, " open=1 fixable=0 changes=0 no_fix_yet=1 ") {
		t.Errorf("stderr lacks result=ok with the open finding that has no fix:\n%s", got)
	}
	tsv, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tsv), "GHSA-w") {
		t.Errorf("stdout lacks the finding's TSV row:\n%s", tsv)
	}
}

// captureStderr returns what fn writes to the process's stderr, where the
// display writes the result line.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		data, err := io.ReadAll(r)
		if err != nil {
			t.Error(err)
		}
		done <- string(data)
	}()
	fn()
	os.Stderr = saved
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return <-done
}
