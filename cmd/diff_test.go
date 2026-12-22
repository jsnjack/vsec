package cmd

import (
	"bytes"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/scan"
	"github.com/jsnjack/vsec/internal/target"
)

// statusLine is a stderr line without a terminal: it starts with its status.
var statusLine = regexp.MustCompile(`^(ok|warning|failed|cancelled|progress) |^result=`)

// A comparison's result is failed, and vsec exits 1, when a side could not
// be read completely; otherwise a warning when B added a vulnerability, and
// ok when it added none. Every stderr line starts with its status.
func TestPrintDiff(t *testing.T) {
	curl := findings.Finding{Location: "web", Ecosystem: "rpm", Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-11352", Severity: findings.High, Shipped: true}
	cases := []struct {
		name       string
		a, b       []findings.Finding
		failures   []string
		format     string
		wantResult string
		wantErr    error
		wantOut    string
	}{
		{"B fixed what A had", []findings.Finding{curl}, nil, nil, "", "result=ok ", nil, "fixed\thigh\tCVE-2026-11352"},
		{"B added a vulnerability", nil, []findings.Finding{curl}, nil, "", "result=warning ", nil, "new\thigh\tCVE-2026-11352"},
		{"B could not be read completely", nil, []findings.Finding{curl}, []string{"image api: 401 unauthorized"}, "", "result=failed ", ErrReported, "new\thigh\tCVE-2026-11352"},
		{"the page of a side that could not be read", nil, []findings.Finding{curl}, []string{"image api: 401 unauthorized"}, formatHTML, "result=failed ", ErrReported, "<html"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := useStdout(t)
			outs := [2]*scan.Outcome{{Title: "a", Findings: c.a}, {Title: "b", Findings: c.b, Failures: c.failures}}
			targets := [2]target.Target{{Kind: target.Image, Input: "registry.example.com/shop/web:v1"}, {Kind: target.Image, Input: "registry.example.com/shop/web:v2"}}
			diff := report.Diff{A: report.Header{Title: targets[0].Input}, B: report.Header{Title: targets[1].Input}}
			diff.Changes = report.Compare(c.a, c.b, nil, nil)
			var errOut bytes.Buffer
			err := printDiff(display.New(&errOut), diff, outs, targets, [2]string{"v1", "v2"}, time.Date(2026, 12, 8, 12, 40, 0, 0, time.UTC), output{format: c.format})
			if !errors.Is(err, c.wantErr) {
				t.Errorf("printDiff = %v, want %v", err, c.wantErr)
			}
			lines := strings.Split(strings.TrimSuffix(errOut.String(), "\n"), "\n")
			if last := lines[len(lines)-1]; !strings.HasPrefix(last, c.wantResult) {
				t.Errorf("result line %q, want %q", last, c.wantResult)
			}
			for _, l := range lines {
				if !statusLine.MatchString(l) {
					t.Errorf("stderr line %q does not start with its status", l)
				}
			}
			if got := out(); !strings.Contains(got, c.wantOut) {
				t.Errorf("stdout %q, want it to hold %q", got, c.wantOut)
			}
		})
	}
}

// --fail-on new fails a comparison, and vsec exits 1, when B added a
// vulnerability, after the rows are printed, so a pull request's check says
// which; one that only fixed or kept vulnerabilities passes. It fails too when
// a base image of either side is unread, which hides what B added. The CI summary
// is appended either way.
func TestPrintDiffFailOnNew(t *testing.T) {
	const base = "registry.example.com/shop/base:2"
	curl := findings.Finding{Location: "web", Ecosystem: "rpm", Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-11352", Severity: findings.High, Shipped: true}
	for _, c := range []struct {
		name       string
		a, b       []findings.Finding
		unread     [2][]string // base images each side could not read
		pass       bool        // without --fail-on new
		wantResult string
		wantGate   string // the result line's error; "" when the command passes
	}{
		{"B added one", nil, []findings.Finding{curl}, [2][]string{}, false, "result=failed ", "--fail-on new: B adds 1 vulnerability"},
		{"B fixed one", []findings.Finding{curl}, nil, [2][]string{}, false, "result=ok ", ""},
		{"both have it", []findings.Finding{curl}, []findings.Finding{curl}, [2][]string{}, false, "result=ok ", ""},
		{"B's base image is unread", []findings.Finding{curl}, nil, [2][]string{nil, {base}}, false, "result=failed ", "--fail-on new: could not read 1 base image: " + base},
		{"A's base image is unread", []findings.Finding{curl}, []findings.Finding{curl}, [2][]string{{base}, nil}, false, "result=failed ", "--fail-on new: could not read 1 base image: " + base},
		{"B added one and both miss a base image", nil, []findings.Finding{curl}, [2][]string{{base}, {base}}, false, "result=failed ", "--fail-on new: B adds 1 vulnerability; could not read 1 base image: " + base},
		{"an unread base image without the flag", []findings.Finding{curl}, nil, [2][]string{nil, {base}}, true, "result=warning ", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			summary := t.TempDir() + "/summary.md"
			t.Setenv("WAKE_SUMMARY", summary)
			t.Setenv("GITHUB_STEP_SUMMARY", "")
			out := useStdout(t)
			outs := [2]*scan.Outcome{{Title: "a", Findings: c.a, UnreadBases: c.unread[0]}, {Title: "b", Findings: c.b, UnreadBases: c.unread[1]}}
			targets := [2]target.Target{{Kind: target.Repo, Input: "github.com/acme/shop@0123456789012345678901234567890123456789"}, {Kind: target.Directory, Input: "/src/shop"}}
			diff := report.Diff{A: report.Header{Title: targets[0].Input}, B: report.Header{Title: "~/shop"}}
			diff.Changes = report.Compare(c.a, c.b, nil, nil)
			var errOut bytes.Buffer
			err := printDiff(display.New(&errOut), diff, outs, targets, [2]string{"main", "shop"}, time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), output{failOnNew: !c.pass})
			if failed := errors.Is(err, ErrReported); failed != (c.wantGate != "") || err != nil && !failed {
				t.Errorf("printDiff = %v, want the gate %q", err, c.wantGate)
			}
			lines := strings.Split(strings.TrimSuffix(errOut.String(), "\n"), "\n")
			last := lines[len(lines)-1]
			if !strings.HasPrefix(last, c.wantResult) || strings.Contains(last, "error=") != (c.wantGate != "") || !strings.Contains(last, c.wantGate) {
				t.Errorf("result line %q, want %q with the error %q", last, c.wantResult, c.wantGate)
			}
			if got := out(); !strings.Contains(got, "CVE-2026-11352") {
				t.Errorf("stdout %q, want the rows", got)
			}
			if data, err := os.ReadFile(summary); err != nil || !strings.Contains(string(data), "### vsec diff: github.com/acme/shop@") {
				t.Errorf("CI summary %q, %v; want the comparison", data, err)
			}
		})
	}
}

// A base image named by a variable without a default counts as unread only
// when B uses it in more files than A.
func TestUnreadBases(t *testing.T) {
	const v, unknown = "${BASE_IMAGE}", "${BASE_IMAGE} (a variable without a default)"
	for _, c := range []struct {
		name string
		a, b *scan.Outcome
		want []string
	}{
		{"none", &scan.Outcome{}, &scan.Outcome{}, nil},
		{"both sides have the variable", &scan.Outcome{UnresolvedBases: []string{v}}, &scan.Outcome{UnresolvedBases: []string{v}}, nil},
		{"B dropped it", &scan.Outcome{UnresolvedBases: []string{v}}, &scan.Outcome{}, nil},
		{"B added it", &scan.Outcome{}, &scan.Outcome{UnresolvedBases: []string{v}}, []string{unknown}},
		{"B uses it in one more file", &scan.Outcome{UnresolvedBases: []string{v}}, &scan.Outcome{UnresolvedBases: []string{v, v}}, []string{unknown}},
		{"beside an unread image of both", &scan.Outcome{UnreadBases: []string{"x:1"}}, &scan.Outcome{UnreadBases: []string{"x:1"}, UnresolvedBases: []string{v}}, []string{unknown, "x:1"}},
	} {
		if got := unreadBases([2]*scan.Outcome{c.a, c.b}); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// diff takes A and B, or --base and at most B, and says which.
func TestDiffArgs(t *testing.T) {
	for _, c := range []struct {
		base    string
		args    []string
		wantErr string
	}{
		{"", []string{"a", "b"}, ""},
		{"", []string{"a"}, "two targets, A and B, or --base REF"},
		{"main", nil, ""},
		{"main", []string{"."}, ""},
		{"main", []string{"a", "b"}, "--base takes one target"},
	} {
		cmd := diffCommand()
		if c.base != "" {
			if err := cmd.Flags().Set("base", c.base); err != nil {
				t.Fatal(err)
			}
		}
		err := cmd.Args(cmd, c.args)
		if (err == nil) != (c.wantErr == "") || err != nil && !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("--base %q %v: %v, want %q", c.base, c.args, err, c.wantErr)
		}
	}
}

// The files of --output hold the comparison in the format of their names, each
// a task line before the result line. One that cannot be written fails the
// comparison after it is printed.
func TestPrintDiffWritesOutputFiles(t *testing.T) {
	curl := findings.Finding{Location: "web", Ecosystem: "rpm", Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-11352", Severity: findings.High, Shipped: true}
	dir := t.TempDir()
	page, tsv, missing := dir+"/diff.html", dir+"/diff.tsv", dir+"/missing/diff.tsv"
	for _, c := range []struct {
		name       string
		files      []outputFile
		wantResult string
		wantErr    error
	}{
		{"written", []outputFile{{page, formatHTML}, {tsv, formatTSV}}, "result=ok ", nil},
		{"not written", []outputFile{{missing, formatTSV}}, "result=failed ", ErrReported},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := useStdout(t)
			outs := [2]*scan.Outcome{{Title: "a", Findings: []findings.Finding{curl}}, {Title: "b"}}
			targets := [2]target.Target{{Kind: target.Image, Input: "registry.example.com/shop/web:v1"}, {Kind: target.Image, Input: "registry.example.com/shop/web:v2"}}
			diff := report.Diff{A: report.Header{Title: targets[0].Input}, B: report.Header{Title: targets[1].Input}}
			diff.Changes = report.Compare(outs[0].Findings, nil, nil, nil)
			var errOut bytes.Buffer
			err := printDiff(display.New(&errOut), diff, outs, targets, [2]string{"v1", "v2"}, time.Date(2026, 12, 8, 12, 40, 0, 0, time.UTC), output{files: c.files})
			if !errors.Is(err, c.wantErr) {
				t.Errorf("printDiff = %v, want %v", err, c.wantErr)
			}
			lines := strings.Split(strings.TrimSuffix(errOut.String(), "\n"), "\n")
			if last := lines[len(lines)-1]; !strings.HasPrefix(last, c.wantResult) {
				t.Errorf("result line %q, want %q", last, c.wantResult)
			}
			for _, f := range c.files {
				if !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, " task=output:"+f.path+" ") }) {
					t.Errorf("stderr %q, want a task line for %s", errOut.String(), f.path)
				}
			}
			if got := out(); !strings.Contains(got, "fixed\thigh\tCVE-2026-11352") {
				t.Errorf("stdout %q, want the TSV", got)
			}
		})
	}
	for path, want := range map[string]string{page: "<html", tsv: "fixed\thigh\tCVE-2026-11352"} {
		if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%s = %.80q, %v; want it to hold %q", path, data, err, want)
		}
	}
}

// Without a terminal the sides are not announced: the result line names
// them, and a line without a status would break the logfmt output.
func TestAnnounceSideOnlyLive(t *testing.T) {
	var errOut bytes.Buffer
	d := display.New(&errOut)
	announceSide(d, "A", "registry.example.com/shop/web:v1")
	closeDisplay(d)
	if errOut.Len() > 0 {
		t.Errorf("stderr %q, want nothing", errOut.String())
	}
}

// useStdout sends the command's stdout to a file for the test and returns
// what was written to it.
func useStdout(t *testing.T) func() string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	prev := stdout
	stdout = f
	t.Cleanup(func() {
		stdout = prev
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	return func() string {
		data, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
}
