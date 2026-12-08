package report

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jsnjack/secscan/internal/findings"
)

func sample() []findings.Finding {
	return []findings.Finding{
		{Location: "web", Ecosystem: "rpm", Package: "openssl", Version: "3.2.1-1.fc44", ID: "CVE-2026-1", Advisory: "FEDORA-2026-aa", Severity: findings.High, Shipped: true, FixedIn: "3.2.2-1.fc44", FixState: findings.FixAvailable},
		{Location: "web", Ecosystem: "rpm", Package: "openssl", Version: "3.2.1-1.fc44", ID: "CVE-2026-2", Advisory: "FEDORA-2026-aa", Severity: findings.Medium, Shipped: true},
		{Location: "source", Ecosystem: "npm", Package: "jest", Version: "29.0.0", ID: "GHSA-x", Severity: findings.Critical, Shipped: false},
		{Location: "worker", Ecosystem: "go-module", Package: "golang.org/x/net", Version: "v0.1.0", ID: "GO-2026-1", Severity: findings.High, Shipped: true, Reachability: findings.ReachNotPresent},
		{Location: "worker", Ecosystem: "go-module", Package: "golang.org/x/text", Version: "v0.3.0", ID: "CVE-2026-3", Severity: findings.Low, Shipped: true, KEV: true, Paths: []string{"/usr/bin/a\tb"}},
	}
}

func TestCount(t *testing.T) {
	c := Count(sample())
	if c.Open != 3 || c.NotShipped != 1 || c.NotPresent != 1 || c.KEV != 1 || c.Locations != 2 {
		t.Errorf("counts %+v", c)
	}
	if c.BySeverity[findings.High] != 1 || c.BySeverity[findings.Critical] != 0 {
		t.Errorf("by severity %v: not-shipped and not-present findings must not count", c.BySeverity)
	}
}

func TestTerminal(t *testing.T) {
	tests := []struct {
		name   string
		header Header
		list   []findings.Finding
		want   []string
		absent []string
	}{
		{
			name:   "RPM ids of one update share a row",
			header: Header{Title: "app v1", Details: []string{"commit abc", "saved"}, Unit: "locations"},
			list:   sample(),
			want:   []string{"app v1 · commit abc · saved", "CVE-2026-1 +1", "FEDORA-2026-aa", "3 open findings in 2 locations", "1 known exploited", "1 not shipped", "1 not affected", "fix unknown"},
		},
		{
			name:   "no unit leaves the count of locations out",
			header: Header{Title: "~/src/app"},
			list:   sample()[4:],
			want:   []string{"! 1 open finding · 1 known exploited"},
			absent: []string{" in "},
		},
		{
			name:   "nothing open",
			header: Header{Title: "img", Unit: "locations"},
			want:   []string{"✓ 0 open findings"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := Terminal(&b, false, tt.header, tt.list); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			last := out[strings.LastIndex(strings.TrimRight(out, "\n"), "\n"):]
			for _, a := range tt.absent {
				if strings.Contains(last, a) {
					t.Errorf("result line %q contains %q", last, a)
				}
			}
			if strings.Contains(out, "\x1b[") {
				t.Errorf("colour codes without colour:\n%q", out)
			}
		})
	}
}

func TestTSV(t *testing.T) {
	var b bytes.Buffer
	list := sample()
	list[0].Inventory = "image:sha256:aa"
	if err := TSV(&b, list); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != len(list)+1 {
		t.Fatalf("%d lines, want header and %d rows", len(lines), len(list))
	}
	if lines[0] != strings.Join(TSVHeader, "\t") {
		t.Errorf("header %q", lines[0])
	}
	for i, line := range lines {
		if got := len(strings.Split(line, "\t")); got != len(TSVHeader) {
			t.Errorf("line %d has %d columns, want %d: %q", i, got, len(TSVHeader), line)
		}
	}
	row := strings.Split(lines[1], "\t")
	col := func(name string) string {
		for i, h := range TSVHeader {
			if h == name {
				return row[i]
			}
		}
		t.Fatalf("no column %s", name)
		return ""
	}
	if col("severity") != "high" || col("fix_state") != "fixed" || col("open") != "true" || col("inventory") != "image:sha256:aa" {
		t.Errorf("row %q", lines[1])
	}
	if !strings.Contains(lines[4], "not-present") {
		t.Errorf("reachability must have no spaces: %q", lines[4])
	}
}

func TestMarkdown(t *testing.T) {
	var many []findings.Finding
	for i := range maxSummaryRows + 5 {
		many = append(many, findings.Finding{Location: "web", Ecosystem: "npm", Package: fmt.Sprintf("p%d", i), Version: "1", ID: fmt.Sprintf("GHSA-%d", i), Severity: findings.Critical, Shipped: true})
	}
	tests := []struct {
		name string
		h    Header
		list []findings.Finding
		want []string
	}{
		{"notes and escaping", Header{Title: "app | v1", Notes: []string{"image web: 401 unauthorized"}}, sample(),
			[]string{`### secscan: app \| v1`, "- ⚠️ image web: 401 unauthorized", "| **Total** | **3** |", "Critical and high findings (1)"}},
		{"rows are capped", Header{Title: "big"}, many, []string{fmt.Sprintf("%d more in the full output", 5)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := Markdown(&b, tt.h, tt.list); err != nil {
				t.Fatal(err)
			}
			for _, w := range tt.want {
				if !strings.Contains(b.String(), w) {
					t.Errorf("summary lacks %q:\n%s", w, b.String())
				}
			}
		})
	}
}

func TestAppendSummary(t *testing.T) {
	path := t.TempDir() + "/summary.md"
	t.Setenv("WAKE_SUMMARY", path)
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	for range 2 {
		if err := AppendSummary(Header{Title: "app"}, sample()); err != nil {
			t.Fatal(err)
		}
	}
	data, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(data, "### secscan: app"); n != 2 {
		t.Errorf("%d summaries, want 2 appended", n)
	}
}

func TestSort(t *testing.T) {
	list := sample()
	Sort(list)
	for i := 1; i < len(list); i++ {
		if list[i].Severity > list[i-1].Severity {
			t.Fatalf("not sorted by severity: %v before %v", list[i-1].Severity, list[i].Severity)
		}
	}
}

func readFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	return string(data), err
}
