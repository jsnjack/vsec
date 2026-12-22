package cmd

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/report"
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

// --fail-on fixable fails the command while something is fixable, after
// printing the findings, and passes with open vulnerabilities that have no fix.
func TestFailOnFixable(t *testing.T) {
	const base = "registry.example.com/shop/base:2"
	fixable := findings.Finding{Location: "web", Ecosystem: "npm", Package: "ws", Version: "8.0.0", ID: "GHSA-w", Severity: findings.High, Shipped: true, FixState: findings.FixAvailable, FixedIn: "8.0.1"}
	waits := findings.Finding{Location: "web", Ecosystem: "npm", Package: "tar", Version: "7.0.0", ID: "GHSA-t", Severity: findings.Critical, Shipped: true, FixState: findings.FixNone}
	cases := []struct {
		name   string
		list   []findings.Finding
		unread []string // base images
		out    output
		gate   string // the result line's error; "" when the command passes
		result string
	}{
		{"fixable", []findings.Finding{fixable, waits}, nil, output{format: formatJSON, failOnFixable: true}, "--fail-on fixable: 1 fixable by 1 change", `result=failed open=2 fixable=1`},
		{"fixable without the flag", []findings.Finding{fixable, waits}, nil, output{format: formatJSON}, "", `result=warning open=2 fixable=1`},
		{"only no fix yet", []findings.Finding{waits}, nil, output{format: formatJSON, failOnFixable: true}, "", `result=ok open=1 fixable=0`},
		{"an unread base image", []findings.Finding{waits}, []string{base}, output{format: formatJSON, failOnFixable: true}, "--fail-on fixable: could not read 1 base image: " + base, `result=failed open=1 fixable=0`},
		{"fixable and an unread base image", []findings.Finding{fixable, waits}, []string{base}, output{format: formatJSON, failOnFixable: true}, "--fail-on fixable: 1 fixable by 1 change; could not read 1 base image: " + base, `result=failed open=2 fixable=1`},
		{"an unread base image without the flag", []findings.Finding{waits}, []string{base}, output{format: formatJSON}, "", `result=ok open=1 fixable=0`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file, err := os.Create(t.TempDir() + "/stdout")
			if err != nil {
				t.Fatal(err)
			}
			stdout = file
			defer func() { stdout = os.Stdout }()
			counts := report.Count(c.list)
			h := report.Header{Title: "shop", UnreadBases: c.unread}
			got := captureStderr(t, func() {
				if err := printFindings(newDisplay(), h, c.list, c.list, counts, countFields(counts, h), false, c.out, "shop", report.Page{}); errors.Is(err, ErrReported) != (c.gate != "") {
					t.Errorf("printFindings = %v, want the gate %q", err, c.gate)
				}
			})
			if !strings.Contains(got, c.result) || strings.Contains(got, "error=") != (c.gate != "") || !strings.Contains(got, c.gate) {
				t.Errorf("stderr:\n%s\nwant %s", got, c.result)
			}
			if b, err := os.ReadFile(file.Name()); err != nil || !strings.Contains(string(b), `"no_fix_yet": [`) || !strings.Contains(string(b), "GHSA-t") {
				t.Errorf("stdout lacks the plan: %v\n%s", err, b)
			}
		})
	}
}
