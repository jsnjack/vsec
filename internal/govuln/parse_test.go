package govuln

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		want    []findings.Finding
	}{
		{
			name:    "binary mode",
			fixture: "testdata/binary.json",
			want: []findings.Finding{
				{
					Ecosystem: inventory.Go, Package: "golang.org/x/net", Version: "v0.59.0",
					ID: "GO-2026-7000", FixState: findings.FixNone,
					Reachability: findings.ReachPresent,
				},
				{
					Ecosystem: inventory.GoStdlib, Package: "stdlib", Version: "go1.27.0",
					ID: "CVE-2026-94448", Aliases: []string{"GO-2026-6599"},
					FixState: findings.FixAvailable, FixedIn: "go1.27.2",
					Reachability: findings.ReachNotPresent,
				},
				{
					Ecosystem: inventory.GoStdlib, Package: "stdlib", Version: "go1.27.0",
					ID: "CVE-2026-78659", Aliases: []string{"GO-2026-6603"},
					FixState: findings.FixAvailable, FixedIn: "go1.27.2",
					Reachability: findings.ReachPresent,
				},
				{
					Ecosystem: inventory.GoStdlib, Package: "stdlib", Version: "go1.27.0",
					ID: "CVE-2026-11111", Aliases: []string{"GO-2026-6605", "GHSA-aaaa-bbbb-cccc"},
					FixState: findings.FixAvailable, FixedIn: "go1.27.3",
					Reachability: findings.ReachNotPresent,
				},
			},
		},
		{
			name:    "source mode",
			fixture: "testdata/source.json",
			want: []findings.Finding{
				{
					Ecosystem: inventory.Go, Package: "example.com/lib", Version: "v1.3.0",
					ID: "CVE-2026-22222", Aliases: []string{"GO-2026-7001", "GHSA-dddd-eeee-ffff"},
					FixState: findings.FixAvailable, FixedIn: "v1.4.0",
					Reachability: findings.ReachCalled,
				},
				{
					Ecosystem: inventory.Go, Package: "example.com/other", Version: "v2.1.0",
					ID: "GO-2026-7002", Aliases: []string{"GHSA-gggg-hhhh-iiii"},
					FixState: findings.FixAvailable, FixedIn: "v2.1.1",
					Reachability: findings.ReachNotPresent,
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.Open(tt.fixture)
			if err != nil {
				t.Fatal(err)
			}
			defer closeTestFile(t, f)
			got, err := Parse(f)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			for i := range tt.want {
				tt.want[i].Severity = findings.Unknown
				tt.want[i].Matchers = []string{findings.MatcherGovulncheck}
				tt.want[i].Data = findings.DataAdvisory
				tt.want[i].Shipped = true
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Parse findings differ\ngot:  %+v\nwant: %+v", got, tt.want)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "truncated stream", input: `{"config": {"scan_mode": "binary"}} {"finding": {`, want: "parse govulncheck output"},
		{name: "finding without trace", input: `{"finding": {"osv": "GO-2026-1"}}`, want: "has no trace"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.input))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestNormalizeGoVersion(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"go1.27.4-X:nodwarf5", "go1.27.4"},
		{"go1.27.4", "go1.27.4"},
		{"go1.21.0 X:boringcrypto", "go1.21.0"},
		{"go1.28rc1", "go1.28rc1"},
		{"go1.20", "go1.20"},
		{"go1.22.3-X:nodwarf5,loopvar", "go1.22.3"},
		{"devel go1.28-abcdef", "devel go1.28-abcdef"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := NormalizeGoVersion(tt.in); got != tt.want {
				t.Errorf("NormalizeGoVersion(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSemverToGoTag(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"v1.27.4", "go1.27.4"},
		{"v1.21.0", "go1.21.0"},
		{"v1.20.0", "go1.20"},
		{"v1.20.3", "go1.20.3"},
		{"v1.28.0-rc.1", "go1.28rc1"},
		{"go1.27.4", "go1.27.4"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := semverToGoTag(tt.in); got != tt.want {
				t.Errorf("semverToGoTag(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeExtract(t *testing.T) {
	tests := []struct {
		name string
		blob string
		want string
	}{
		{
			name: "vendor suffix removed",
			blob: `{"name":"govulncheck-extract","version":"0.1.0"}` + "\n" + `{"path":"example.com/x","goVersion":"go1.27.4-X:nodwarf5","goos":"linux"}` + "\n",
			want: `{"name":"govulncheck-extract","version":"0.1.0"}` + "\n" + `{"goVersion":"go1.27.4","goos":"linux","path":"example.com/x"}` + "\n",
		},
		{
			name: "plain version kept",
			blob: `{"name":"govulncheck-extract","version":"0.1.0"}` + "\n" + `{"goVersion":"go1.27.4"}` + "\n",
			want: `{"name":"govulncheck-extract","version":"0.1.0"}` + "\n" + `{"goVersion":"go1.27.4"}` + "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeExtract([]byte(tt.blob))
			if err != nil {
				t.Fatalf("normalizeExtract: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("normalizeExtract =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func closeTestFile(t *testing.T, f *os.File) {
	t.Helper()
	if err := f.Close(); err != nil {
		t.Errorf("close %s: %v", f.Name(), err)
	}
}

// govulncheck 1.10 names the module of a package in a binary by the first
// matching prefix it meets, so a package of a nested module can come under
// its parent module. The finding belongs to the module that owns the package,
// whichever govulncheck named.
func TestParseNestedModule(t *testing.T) {
	const stream = `{"config":{"scan_mode":"binary","scan_level":"symbol"}}
{"SBOM":{"modules":[{"path":"go.opentelemetry.io/otel","version":"v1.38.0"},{"path":"go.opentelemetry.io/otel/sdk","version":"v1.37.0"},{"path":"stdlib","version":"v1.27.0"}]}}
{"osv":{"id":"GO-2026-4394","aliases":["CVE-2026-24051","GHSA-9h8m-3fm2-qjrq"]}}
{"finding":{"osv":"GO-2026-4394","fixed_version":"v1.40.0","trace":[{"module":"go.opentelemetry.io/otel/sdk","version":"v1.37.0"}]}}
{"finding":{"osv":"GO-2026-4394","fixed_version":"v1.40.0","trace":[{"module":"go.opentelemetry.io/otel","version":"v1.38.0","package":"go.opentelemetry.io/otel/sdk/resource"}]}}
{"finding":{"osv":"GO-2026-4394","fixed_version":"v1.40.0","trace":[{"module":"go.opentelemetry.io/otel","version":"v1.38.0","package":"go.opentelemetry.io/otel/sdk/resource","function":"Default"}]}}
`
	got, err := Parse(strings.NewReader(stream))
	if err != nil {
		t.Fatal(err)
	}
	want := []findings.Finding{{
		Ecosystem: inventory.Go, Package: "go.opentelemetry.io/otel/sdk", Version: "v1.37.0",
		ID: "CVE-2026-24051", Aliases: []string{"GO-2026-4394", "GHSA-9h8m-3fm2-qjrq"},
		Severity: findings.Unknown, FixState: findings.FixAvailable, FixedIn: "v1.40.0",
		Matchers: []string{findings.MatcherGovulncheck}, Data: findings.DataAdvisory,
		Reachability: findings.ReachPresent, Shipped: true,
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Parse =\n%+v\nwant\n%+v", got, want)
	}
}
