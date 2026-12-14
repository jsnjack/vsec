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
			err := printDiff(display.New(&errOut), diff, outs, targets, time.Date(2026, 12, 8, 12, 40, 0, 0, time.UTC), output{format: c.format})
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
			err := printDiff(display.New(&errOut), diff, outs, targets, time.Date(2026, 12, 8, 12, 40, 0, 0, time.UTC), output{files: c.files})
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
