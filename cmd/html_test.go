package cmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/report"
)

func TestReportFileName(t *testing.T) {
	cases := map[string]string{
		"shop-v1.4.2":     "shop-v1.4.2.html",
		"fedora:44":       "fedora-44.html",
		"../../etc/x y":   "etc-x-y.html",
		"~":               "report.html",
		"app v1.2 (beta)": "app-v1.2-beta.html",
	}
	for in, want := range cases {
		if got := reportFileName(in); got != want {
			t.Errorf("reportFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The output flags are checked before a scan: what stdout gets, and each
// file's format by its extension. Format names, as grype -o json takes them,
// are refused as file names.
func TestOutputFlags(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		flags   outputFlags
		want    output
		wantErr string
	}{
		{"nothing", outputFlags{}, output{}, ""},
		{"--format html", outputFlags{format: "html"}, output{format: formatHTML}, ""},
		{"--html", outputFlags{html: true}, output{format: formatHTML}, ""},
		{"--html --format html", outputFlags{html: true, format: "html"}, output{format: formatHTML}, ""},
		{"--html --format tsv", outputFlags{html: true, format: "tsv"}, output{}, "name different formats"},
		{"--format json", outputFlags{format: "json", plan: true}, output{format: formatJSON}, ""},
		{"--html --format json", outputFlags{html: true, format: "json", plan: true}, output{}, "name different formats"},
		{"--format json of a comparison", outputFlags{format: "json"}, output{}, "no fix plan"},
		{"--format csv", outputFlags{format: "csv", plan: true}, output{}, "use json, html or tsv"},
		{"--fail-on fixable", outputFlags{failOn: "fixable", plan: true}, output{failOnFixable: true}, ""},
		{"--fail-on high", outputFlags{failOn: "high", plan: true}, output{}, "use fixable"},
		{"--fail-on new of a scan", outputFlags{failOn: "new", plan: true}, output{}, "use fixable"},
		{"--fail-on new of a comparison", outputFlags{failOn: "new"}, output{failOnNew: true}, ""},
		{"--fail-on fixable of a comparison", outputFlags{failOn: "fixable"}, output{}, "use new"},
		{"two files", outputFlags{files: []string{dir + "/r.html", dir + "/f.TSV"}}, output{files: []outputFile{{dir + "/r.html", formatHTML}, {dir + "/f.TSV", formatTSV}}}, ""},
		{"a file besides --format tsv", outputFlags{format: "tsv", files: []string{dir + "/r.html"}}, output{format: formatTSV, files: []outputFile{{dir + "/r.html", formatHTML}}}, ""},
		{"a name without .html or .tsv", outputFlags{files: []string{dir + "/r"}}, output{}, "name the file .html"},
		{"a .json name", outputFlags{files: []string{dir + "/r.json"}, plan: true}, output{files: []outputFile{{dir + "/r.json", formatJSON}}}, ""},
		{"a .json name of a comparison", outputFlags{files: []string{dir + "/r.json"}}, output{}, "no fix plan"},
		{"a format", outputFlags{files: []string{"html"}}, output{}, "takes a file name"},
		{"a format in capitals", outputFlags{files: []string{"JSON"}}, output{}, "takes a file name"},
		{"syft's format=file", outputFlags{files: []string{"html=r.html"}}, output{}, "takes a file name"},
		{"a directory", outputFlags{files: []string{dir + "/d.html"}}, output{}, "is a directory"},
		{"a missing directory", outputFlags{files: []string{dir + "/missing/r.html"}}, output{}, "does not exist"},
	}
	if err := os.Mkdir(filepath.Join(dir, "d.html"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.flags.resolve()
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("resolve = %v, want an error with %q", err, c.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Errorf("resolve = %+v, %v; want %+v", got, err, c.want)
			}
		})
	}
}

// A write that fails keeps the earlier file whole and leaves no temporary
// file, unlike the shell's >, which empties the file first.
func TestWriteFileKeepsEarlierFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.html")
	if err := os.WriteFile(path, []byte("earlier"), 0o640); err != nil {
		t.Fatal(err)
	}
	err := writeFile(path, 0o666, func(w io.Writer) error {
		if _, err := io.WriteString(w, "half"); err != nil {
			return err
		}
		return errors.New("cancelled")
	})
	if err == nil {
		t.Fatal("writeFile succeeded, want the write's error")
	}
	if data, _ := os.ReadFile(path); string(data) != "earlier" {
		t.Errorf("file holds %q, want the earlier file", data)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("directory holds %v, want only r.html", entries)
	}
}

// A file written again keeps its permissions, as with >, and a symbolic link
// keeps pointing to the file it names.
func TestWriteFileReplacesInPlace(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "r.html"), filepath.Join(dir, "latest.html")
	if err := os.WriteFile(path, []byte("earlier"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Set apart from the umask, which may take the group's bits.
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("r.html", link); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(link, 0o666, func(w io.Writer) error { _, err := io.WriteString(w, "new"); return err }); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("%s is no longer a link: %v, %v", link, info, err)
	}
	info, err = os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("%s: %v, %v; want mode 0640", path, info, err)
	}
	if data, _ := os.ReadFile(path); string(data) != "new" {
		t.Errorf("file holds %q, want the new content", data)
	}
}

// A new file gets no more permissions than asked for: the cache's pages stay
// the user's own.
func TestWriteFileNewFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "page.html")
	if err := writeFile(path, 0o600, func(w io.Writer) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%s: %v, %v; want mode 0600", path, info, err)
	}
}

// A scan's --output files hold the page and the TSV of the same findings; the
// TSV only the ecosystems --ecosystem shows, as on stdout. One that cannot be
// written fails the scan after the findings are printed.
func TestPrintFindingsWritesOutputFiles(t *testing.T) {
	curl := findings.Finding{Location: "web", Ecosystem: "rpm", Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-11352", Severity: findings.High, Shipped: true}
	yaml := findings.Finding{Location: "web", Ecosystem: "python", Package: "pyyaml", Version: "5.3", ID: "GHSA-8q59-q68h-6hv4", Severity: findings.Critical, Shipped: true}
	list := []findings.Finding{curl, yaml}
	shown, hidden := report.FilterEcosystems(list, []string{"rpm"})
	h := report.Header{Title: "web", Ecosystems: []string{"rpm"}, HiddenOpen: hidden}
	c := report.Count(shown)
	dir := t.TempDir()
	page, tsv := filepath.Join(dir, "r.html"), filepath.Join(dir, "r.tsv")

	out := useStdout(t)
	var errOut bytes.Buffer
	o := output{files: []outputFile{{page, formatHTML}, {tsv, formatTSV}}}
	if err := printFindings(display.New(&errOut), h, list, shown, c, countFields(c, h), false, o, "web", report.Page{}); err != nil {
		t.Fatalf("printFindings = %v", err)
	}
	if got := out(); !strings.Contains(got, "CVE-2026-11352") || strings.Contains(got, "GHSA-8q59") {
		t.Errorf("stdout %q, want the TSV of rpm", got)
	}
	if data, err := os.ReadFile(tsv); err != nil || !strings.Contains(string(data), "CVE-2026-11352") || strings.Contains(string(data), "GHSA-8q59") {
		t.Errorf("%s = %q, %v; want the TSV of rpm", tsv, data, err)
	}
	if data, err := os.ReadFile(page); err != nil || !strings.Contains(string(data), "GHSA-8q59") {
		t.Errorf("%s = %.80q, %v; want the page with every row", page, data, err)
	}
	if !strings.Contains(errOut.String(), "ok task=output:"+tsv+" format=tsv") {
		t.Errorf("stderr %q, want a task line for %s", errOut.String(), tsv)
	}

	errOut.Reset()
	o = output{files: []outputFile{{filepath.Join(dir, "missing", "r.tsv"), formatTSV}}}
	if err := printFindings(display.New(&errOut), h, list, shown, c, countFields(c, h), false, o, "web", report.Page{}); !errors.Is(err, ErrReported) {
		t.Errorf("printFindings = %v, want ErrReported", err)
	}
	lines := strings.Split(strings.TrimSuffix(errOut.String(), "\n"), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "result=failed ") {
		t.Errorf("result line %q, want result=failed", last)
	}
}
