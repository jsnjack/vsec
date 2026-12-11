package report

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
)

// pageScript returns the source of the named functions and constants of
// page.js, which are declared at its top level with two spaces of indent,
// for a test to run in Node.
func pageScript(t *testing.T, names ...string) string {
	t.Helper()
	var b strings.Builder
	for _, name := range names {
		for _, decl := range []struct{ start, end string }{{"\n  function " + name + "(", "\n  }\n"}, {"\n  const " + name + " = ", ";\n"}} {
			i := strings.Index(pageJS, decl.start)
			if i < 0 {
				continue
			}
			j := strings.Index(pageJS[i:], decl.end)
			b.WriteString(pageJS[i:i+j+len(decl.end)] + "\n")
			break
		}
		if !strings.Contains(b.String(), " "+name) {
			t.Fatalf("page.js declares no %s", name)
		}
	}
	return b.String()
}

// runNode runs script in Node and decodes the JSON it prints into out. It
// skips the test where Node is not installed.
func runNode(t *testing.T, script string, out any) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	file := filepath.Join(t.TempDir(), "test.js")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := exec.Command(node, file).Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, script)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatalf("node printed %q: %v", data, err)
	}
}

// The page formats a probability as findings.Percent does, rounded down
// within its band: 9.99% is not the 10% from which exploitation is likely.
func TestPagePercent(t *testing.T) {
	values := []float64{0.97, 0.29, 0.99979, 0.123, 0.0999, 0.034, 0.029, 0.0156, 0.01, 0.00999, 0.0012, 0.00004}
	in, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	runNode(t, pageScript(t, "percent")+"console.log(JSON.stringify("+string(in)+".map(percent)));", &got)
	for i, p := range values {
		if want := findings.Percent(p); i >= len(got) || got[i] != want {
			t.Errorf("page percent(%v) = %q, want %q as findings.Percent", p, got[i], want)
		}
	}
}

// The fix command a reader copies holds only plain names and versions: a
// package name from an image's package database, or a version or advisory
// from vulnerability data, that would add a shell command gives no command.
func TestPageFixCommand(t *testing.T) {
	cases := []struct {
		name string
		row  map[string]any
		want string
	}{
		{"rpm packages of one source", map[string]any{"ecosystem": "rpm", "package": "curl", "packages": []string{"libcurl"}, "fix_to": "8.2-1.el10"}, "dnf upgrade -y curl libcurl"},
		{"Fedora advisory", map[string]any{"ecosystem": "rpm", "package": "curl", "fix_to": "8.2-1.fc44", "advisory": "FEDORA-2026-2f88b83676"}, "dnf upgrade -y --advisory=FEDORA-2026-2f88b83676"},
		{"npm scope", map[string]any{"ecosystem": "npm", "package": "@babel/core", "fix_to": "7.26.10"}, "npm install @babel/core@7.26.10"},
		{"pip", map[string]any{"ecosystem": "python", "package": "requests", "fix_to": "2.32.4"}, "pip install 'requests>=2.32.4'"},
		{"crafted rpm name", map[string]any{"ecosystem": "rpm", "package": "curl", "packages": []string{"x;curl evil|sh"}, "fix_to": "8.2-1.el10"}, ""},
		{"crafted deb name", map[string]any{"ecosystem": "deb", "package": "$(id)", "fix_to": "1.0-2"}, ""},
		{"name that closes pip's quotes", map[string]any{"ecosystem": "python", "package": "x' && sh -c 'id", "fix_to": "1.0"}, ""},
		{"name read as an option", map[string]any{"ecosystem": "apk", "package": "--allow-untrusted", "fix_to": "1.0"}, ""},
		{"crafted advisory", map[string]any{"ecosystem": "rpm", "package": "curl", "fix_to": "8.2-1.fc44", "advisory": "FEDORA-1;id"}, ""},
		{"crafted version", map[string]any{"ecosystem": "go", "package": "golang.org/x/net", "fix_to": "0.38.0 && id"}, ""},
	}
	rows := make([]map[string]any, len(cases))
	for i, c := range cases {
		rows[i] = c.row
	}
	in, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	runNode(t, pageScript(t, "SHELL_WORD", "fixCommand")+"console.log(JSON.stringify("+string(in)+".map(fixCommand)));", &got)
	for i, c := range cases {
		if i >= len(got) || got[i] != c.want {
			t.Errorf("%s: command %q, want %q", c.name, got[i], c.want)
		}
	}
}

// The page's summary counts the rows of the ecosystems its filter shows as
// the result line counts the findings --ecosystem shows: opened with only
// rpm, its cards and Where table match "open=1 hidden=2", not every row.
func TestPageCountsByEcosystem(t *testing.T) {
	list := append(sample(), findings.Finding{Location: "api", Ecosystem: "npm", Package: "ws", Version: "8.0.0", ID: "GHSA-w", Severity: findings.Medium, Shipped: true, KEV: true})
	d := pageDataOf(Header{Title: "app v1", Unit: "locations"}, list, Page{})
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	type counts struct {
		Open       int            `json:"open"`
		BySeverity map[string]int `json:"by_severity"`
		KEV        int            `json:"kev"`
		Fixable    int            `json:"fixable"`
		NotShipped int            `json:"not_shipped"`
		NotPresent int            `json:"not_present"`
		Rejected   int            `json:"rejected"`
		Locations  int            `json:"locations"`
	}
	type location struct {
		Name string `json:"name"`
		Open int    `json:"open"`
		KEV  int    `json:"kev"`
	}
	var got struct {
		All, RPM          counts
		AllPlaces, Places []location
	}
	runNode(t, "const D = "+string(data)+";\nconst rows = D.rows;\nconst locations = D.locations;\n"+pageScript(t, "countsOf", "locationsOf")+
		`const rpm = rows.filter((r) => r.ecosystem === "rpm");
console.log(JSON.stringify({ All: countsOf(rows), RPM: countsOf(rpm), AllPlaces: locationsOf(rows), Places: locationsOf(rpm) }));`, &got)
	want := func(c Counts) counts {
		by := map[string]int{}
		for s, n := range c.BySeverity {
			if n > 0 {
				by[severityKey(s)] = n
			}
		}
		return counts{c.Open, by, c.KEV, c.Fixable, c.NotShipped, c.NotPresent, c.Rejected, c.Locations}
	}
	rpm, hidden := FilterEcosystems(list, []string{"rpm"})
	for _, c := range []struct {
		name      string
		got, want counts
	}{{"every ecosystem", got.All, want(Count(list))}, {"rpm", got.RPM, want(Count(rpm))}} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: page counts %+v, want %+v as Count", c.name, c.got, c.want)
		}
	}
	if got.RPM.Open != 1 || hidden != 2 {
		t.Errorf("rpm: %d open on the page, %d hidden; want 1 and 2", got.RPM.Open, hidden)
	}
	for i, l := range got.AllPlaces {
		if i >= len(d.Locations) || l.Name != d.Locations[i].Name || l.Open != d.Locations[i].Open || l.KEV != d.Locations[i].KEV {
			t.Errorf("every ecosystem: location %d is %+v, want %+v as the data", i, l, d.Locations[i])
		}
	}
	if len(got.Places) == 0 || got.Places[0].Name != "web" || got.Places[0].Open != 1 {
		t.Errorf("rpm: locations %+v; want web first with its one open rpm row", got.Places)
	}
	for _, l := range got.Places[1:] {
		if l.Open != 0 || l.KEV != 0 {
			t.Errorf("rpm: %s counts %d open, %d known exploited; want none outside rpm", l.Name, l.Open, l.KEV)
		}
	}
}
