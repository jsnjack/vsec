package report

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/jsnjack/vsec/internal/findings"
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

// Count counts vulnerabilities, as the HTML report's rows: the two CVEs of
// one openssl update are one.
func TestCount(t *testing.T) {
	c := Count(sample())
	if c.Open != 2 || c.Found != 2 || c.NotShipped != 1 || c.NotPresent != 1 || c.KEV != 1 || c.Fixable != 1 || c.Locations != 2 {
		t.Errorf("counts %+v", c)
	}
	if c.BySeverity[findings.High] != 1 || c.BySeverity[findings.Medium] != 0 || c.BySeverity[findings.Critical] != 0 {
		t.Errorf("by severity %v: the update's medium CVE is in its high row, and not-shipped and not-present findings must not count", c.BySeverity)
	}
}

// A vulnerability in several images counts once, so the count matches the
// rows of the reports.
func TestCountAcrossLocations(t *testing.T) {
	var list []findings.Finding
	for _, image := range []string{"web", "api", "worker"} {
		list = append(list, findings.Finding{Location: image, Ecosystem: "go-module", Package: "stdlib", Version: "go1.27.1", ID: "GO-2026-5", Severity: findings.High, Shipped: true, FixedIn: "1.27.2", FixState: findings.FixAvailable})
	}
	list = append(list,
		findings.Finding{Location: "web", Ecosystem: "npm", Package: "ws", Version: "8.0.0", ID: "GHSA-w", Severity: findings.Medium, Shipped: true},
		findings.Finding{Location: "web", Ecosystem: "npm", Package: "qs", Version: "6.0.0", ID: "CVE-2026-8", Severity: findings.Critical, Shipped: true,
			Details: findings.Details{Status: findings.StatusRejected}})
	c := Count(list)
	if c.Open != 2 || c.Found != 4 || c.Locations != 3 || c.Fixable != 1 || c.Rejected != 1 || c.BySeverity[findings.Critical] != 0 {
		t.Errorf("counts %+v: want stdlib and ws open, stdlib found in 3 images, the rejected CVE apart", c)
	}
	var b bytes.Buffer
	if err := Terminal(&b, false, 0, Header{Title: "app v1", Unit: "images"}, list); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "! 1 fixable by 1 change · 1 with no fix yet · 2 open vulnerabilities in 3 images · 1 rejected CVE") ||
		!strings.Contains(b.String(), "Build with Go 1.27.2") {
		t.Errorf("result line:\n%s", b.String())
	}
	if !strings.Contains(b.String(), "CVE rejected") {
		t.Errorf("the rejected CVE's row does not say so:\n%s", b.String())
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
			want: []string{"app v1 · commit abc · saved", "Rebuild with the distribution's updates: openssl", "FEDORA-2026-aa CVE-2026-1 +1 more",
				"2 open vulnerabilities in 2 locations", "1 known exploited", "1 not shipped", "1 not affected", "a fix: unknown whether there is one"},
		},
		{
			name:   "no unit leaves the count of locations out",
			header: Header{Title: "~/src/app"},
			list:   sample()[4:],
			// Nothing fixable is a pass, also with an open vulnerability.
			want:   []string{"✓ 0 fixable · 1 with no fix yet · 1 open vulnerability · 1 known exploited"},
			absent: []string{" in "},
		},
		{
			name:   "nothing open",
			header: Header{Title: "img", Unit: "locations"},
			want:   []string{"✓ 0 open vulnerabilities"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := Terminal(&b, false, 0, tt.header, tt.list); err != nil {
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
			[]string{`### vsec: app \| v1`, "- ⚠️ image web: 401 unauthorized", "**Fixable: 1** by 1 change · no fix yet: 1 · open: 2",
				"| High | 1 | 0 |", "| **Total** | **1** | **1** |", "Fix plan: 1 change", "No fix yet: 1 package"}},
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
	if n := strings.Count(data, "### vsec: app"); n != 2 {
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

func TestTerminalSourceScan(t *testing.T) {
	list := []findings.Finding{
		{Location: "source", Ecosystem: "npm", Package: "cross-spawn", Version: "7.0.6", ID: "CVE-2026-137199", Severity: findings.Critical, Shipped: true, FixedIn: "7.1.0", FixState: findings.FixAvailable, Paths: []string{"/package-lock.json", "/docs/package-lock.json", "/web/package-lock.json"}},
		{Location: "source", Ecosystem: "npm", Package: "cross-spawn", Version: "7.0.6", ID: "CVE-2026-137197", Severity: findings.High, Shipped: true, FixedIn: "7.1.1", FixState: findings.FixAvailable, Paths: []string{"/package-lock.json", "/docs/package-lock.json", "/web/package-lock.json"}},
		{Location: "source", Ecosystem: "go", Package: "golang.org/x/text", Version: "v0.31.0", ID: "CVE-2026-56851", Severity: findings.High, Shipped: true, Reachability: findings.ReachNotPresent, Paths: []string{"/go.mod"}},
		{Location: "quay.io/almalinux/almalinux:10", Ecosystem: "rpm", Package: "tar", Version: "2:1.35-9.el10_1", ID: "CVE-2005-2541", Severity: findings.Medium, Shipped: true, FixState: findings.FixWontFix},
		{Location: "quay.io/almalinux/almalinux:10", Ecosystem: "rpm", Package: "tar", Version: "2:1.35-9.el10_1", ID: "CVE-2025-45582", Severity: findings.Medium, Shipped: true, FixState: findings.FixNone},
	}
	// The base image it read is a place of its own, with its RPM database:
	// the list of files and the counts stay those of the directory.
	h := Header{Title: "~/src/app", ListFiles: true, Roots: []Root{
		{Location: "source", Kind: "source", Read: "~/src/app", Skipped: []string{"bin"}},
		{Location: "quay.io/almalinux/almalinux:10", Kind: "image", Read: "quay.io/almalinux/almalinux:10 · 3f9a0c1b2d4e"},
	}, Files: []File{
		{Location: "quay.io/almalinux/almalinux:10", Path: "/var/lib/rpm/rpmdb.sqlite", Ecosystem: "rpm", Packages: 140},
		{Path: "2 Containerfiles", Ecosystem: "container", Packages: -1, Note: "1 base image read"},
		{Path: "package-lock.json", Ecosystem: "npm", Packages: 1612, Note: "pins package.json"},
		{Path: "quay.io/almalinux/almalinux:10", Ecosystem: "image", Packages: 140, Note: "base image of Containerfile"},
		{Path: ".github/workflows/ci.yml", Ecosystem: "actions", Packages: 3},
		{Path: "ci/requirements.txt", Ecosystem: "python", Packages: 0, Note: "1 package not pinned: requests", Warn: true},
	}}
	var b bytes.Buffer
	if err := Terminal(&b, false, 0, h, list); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, w := range []string{
		"Scanned 2 locations · 3 files, 1 base image · 1,755 packages",
		"source  ~/src/app · skipped bin",
		"image   quay.io/almalinux/almalinux:10 · 3f9a0c1b2d4e",
		"1,612 packages  pins package.json",
		"! ci/requirements.txt",
		"Change", "Step", "Fixes", "Waits for", "Vulnerability", "Status", "Found in",
		"cross-spawn 7.0.6 → 7.1.1  minor", "npm · docs/package-lock.json and 2 other files",
		"CVE-2026-56851  not affected", "a fix: none released yet · 1 won't fix", "rpm · almalinux:10  CVE-2005-2541, CVE-2025-45582",
		"2 fixable by 1 change · 2 with no fix yet · 4 open vulnerabilities · 1 not affected (vulnerable code not used)",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "rpmdb.sqlite") {
		t.Errorf("a directory scan lists the files of its base image:\n%s", out)
	}
	if strings.Contains(out, "Fix first") {
		t.Errorf("the Fix first section is back:\n%s", out)
	}
	// Languages first, then ecosystems vsec does not name, then base images
	// and container files.
	last := -1
	files := out[strings.Index(out, "    python "):] // after the places
	for _, eco := range []string{"python ", "npm ", "actions ", "image ", "container "} {
		i := strings.Index(files, "    "+eco)
		if i <= last {
			t.Errorf("%q is out of order in the Scanned section:\n%s", eco, out)
		}
		last = i
	}
	var colored bytes.Buffer
	if err := Terminal(&colored, true, 0, h, list); err != nil {
		t.Fatal(err)
	}
	if link := "\x1b]8;;https://nvd.nist.gov/vuln/detail/CVE-2026-137199\x1b\\CVE-2026-137199\x1b]8;;\x1b\\"; !strings.Contains(colored.String(), link) {
		t.Errorf("no terminal link to the CVE:\n%q", colored.String())
	}
}

func TestTerminalOneImage(t *testing.T) {
	img := "quay.io/almalinuxorg/almalinux@sha256:fe654a753668"
	list := []findings.Finding{
		{Location: img, Ecosystem: "rpm", Package: "curl", Version: "8.12.1-6.el10", ID: "CVE-2025-14017", Severity: findings.High, Shipped: true, FixedIn: "8.12.1-9.el10_3", FixState: findings.FixAvailable, Advisory: "ALSA-2026:100685"},
		{Location: img, Ecosystem: "rpm", Package: "sed", Version: "4.9-5.el10", ID: "CVE-2026-5958", Severity: findings.Medium, Shipped: true, FixState: findings.FixNone},
	}
	var b bytes.Buffer
	if err := Terminal(&b, false, 0, Header{Title: "quay.io/almalinuxorg/almalinux:10", Unit: "images"}, list); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	// The header names the image; the rows do not repeat it.
	if strings.Contains(out, "· almalinux") {
		t.Errorf("rows repeat the only image:\n%s", out)
	}
	for _, w := range []string{"Rebuild with the distribution's updates: curl  rebuild", "rpm  ALSA-2026:100685 CVE-2025-14017\n",
		"sed 4.9-5.el10  a fix: none released yet", "rpm  CVE-2026-5958\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestClip(t *testing.T) {
	const link = "\x1b]8;;https://nvd.nist.gov/vuln/detail/CVE-1\x1b\\"
	cases := []struct {
		name, in, want string
		width          int
	}{
		{"fits", "abc", "abc", 3},
		{"cut", "abcdef", "ab…", 3},
		{"escapes do not count", "\x1b[2mabc\x1b[0m", "\x1b[2mabc\x1b[0m", 3},
		{"colour closed after the cut", "\x1b[2mabcdef\x1b[0m", "\x1b[2mab…\x1b[0m", 3},
		{"link closed after the cut", "x " + link + "CVE-1" + linkEnd + " npm", "x " + link + "CV…" + linkEnd, 5},
		{"multi-byte runes", "a → b · c", "a → b…", 6},
	}
	for _, c := range cases {
		if got := clip(c.in, c.width); got != c.want {
			t.Errorf("%s: clip(%q, %d) = %q, want %q", c.name, c.in, c.width, got, c.want)
		}
	}
}

func TestTerminalWidth(t *testing.T) {
	list := []findings.Finding{
		{Location: "source", Ecosystem: "npm", Package: "cross-spawn", Version: "7.0.6", ID: "CVE-2026-137199", Severity: findings.Critical, Shipped: true, FixedIn: "7.1.0", FixState: findings.FixAvailable,
			Paths: []string{"/src/frontend/a-rather-long-directory-name/package-lock.json", "/x/package-lock.json"}},
	}
	var b bytes.Buffer
	if err := Terminal(&b, true, 60, Header{Title: "~/src/app"}, list); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if n := utf8.RuneCountInString(visible(line)); n > 60 {
			t.Errorf("line is %d columns wide, over 60: %q", n, visible(line))
		}
	}
}

// visible drops the escapes from s.
func visible(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			i = escapeEnd(s, i)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func TestUnreleasedGoFix(t *testing.T) {
	f := findings.Finding{Location: "source", Ecosystem: "go", Package: "github.com/gorilla/websocket", Version: "v1.5.3", ID: "GO-2026-6278",
		Severity: findings.Unknown, Shipped: true, FixState: findings.FixAvailable, FixedIn: "v1.5.4-0.20240701034020-0a1b2c3d4e5f", Paths: []string{"/go.mod"}}
	if got := fixText(f); got != "fix not released yet" {
		t.Errorf("fixText = %q, want fix not released yet", got)
	}
	if c := Count([]findings.Finding{f}); c.Fixable != 0 {
		t.Errorf("an unreleased fix counts as a fix: %+v", c)
	}
	f.FixedIn = "v1.5.4-0.20240701034020-0a1b2c3d4e5f, v1.6.0"
	if got := fixText(f); got != "fixed in v1.6.0" {
		t.Errorf("fixText = %q, want fixed in v1.6.0", got)
	}
	// Only Go has pseudo-versions; RPM releases can look alike.
	rpm := findings.Finding{Ecosystem: "rpm", Shipped: true, FixState: findings.FixAvailable, FixedIn: "1.0-20240701034020-0a1b2c3d4e5f"}
	if got := fixText(rpm); got != "fixed in 1.0-20240701034020-0a1b2c3d4e5f" {
		t.Errorf("fixText(rpm) = %q", got)
	}
}

func TestURL(t *testing.T) {
	for id, want := range map[string]string{
		"CVE-2026-1":             "https://nvd.nist.gov/vuln/detail/CVE-2026-1",
		"GHSA-537c-gmf6-5ccf":    "https://github.com/advisories/GHSA-537c-gmf6-5ccf",
		"GO-2026-6278":           "https://pkg.go.dev/vuln/GO-2026-6278",
		"FEDORA-2026-2f88b83676": "https://bodhi.fedoraproject.org/updates/FEDORA-2026-2f88b83676",
		"RHSA-2025:9431":         "https://access.redhat.com/errata/RHSA-2025:9431",
		"ALSA-2025:9431":         "https://osv.dev/vulnerability/ALSA-2025:9431",
		"PYSEC-2024-1":           "https://osv.dev/vulnerability/PYSEC-2024-1",
	} {
		if got := URL(id); got != want {
			t.Errorf("URL(%q) = %q, want %q", id, got, want)
		}
	}
}

// --ecosystem keeps the findings of the named ecosystems and counts only the
// open ones it leaves out: a not-shipped or not-affected finding is no work
// hidden from the reader.
func TestFilterEcosystems(t *testing.T) {
	kept, hidden := FilterEcosystems(sample(), []string{"rpm"})
	if len(kept) != 2 || kept[0].Ecosystem != "rpm" || kept[1].Ecosystem != "rpm" {
		t.Errorf("kept %+v, want the two rpm findings", kept)
	}
	if hidden != 1 {
		t.Errorf("hidden %d, want 1: of the others only x/text is open", hidden)
	}
	if all, hidden := FilterEcosystems(sample(), nil); len(all) != len(sample()) || hidden != 0 {
		t.Errorf("no ecosystems kept %d of %d, hid %d", len(all), len(sample()), hidden)
	}
}

// The table and the summary say how many open vulnerabilities --ecosystem left out,
// so a filtered report never looks complete.
func TestHiddenByEcosystem(t *testing.T) {
	h := Header{Title: "app v1", Unit: "locations", Ecosystems: []string{"rpm"}, HiddenOpen: 1}
	kept, _ := FilterEcosystems(sample(), h.Ecosystems)
	var term bytes.Buffer
	if err := Terminal(&term, false, 0, h, kept); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(term.String(), "1 fixable by 1 change · 1 open vulnerability in 1 location · 1 open vulnerability in other ecosystems not shown") {
		t.Errorf("result line lacks the hidden count:\n%s", term.String())
	}
	var md bytes.Buffer
	if err := Markdown(&md, h, kept); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "Only rpm: 1 open vulnerability in other ecosystems not shown.") {
		t.Errorf("summary lacks the filter:\n%s", md.String())
	}
	h.HiddenOpen = 0
	md.Reset()
	if err := Markdown(&md, h, kept); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "Only rpm.") {
		t.Errorf("summary lacks the filter when nothing open is hidden:\n%s", md.String())
	}
}

// A finding in a package on a host that nothing uses is shown, but counted
// apart from the open ones.
func TestNotUsed(t *testing.T) {
	list := []findings.Finding{
		{Location: "cm", Ecosystem: "rpm", Package: "kernel-core", Version: "7.3.4-300.fc45", ID: "FEDORA-1", Severity: findings.High, Shipped: true, Unused: "installed, not running: kernel 7.3.6-300.fc45.x86_64 runs"},
		{Location: "cm", Ecosystem: "rpm", Package: "kernel-core", Version: "7.3.6-300.fc45", ID: "FEDORA-1", Severity: findings.High, Shipped: true},
	}
	if c := Count(list); c.Open != 1 || c.NotUsed != 1 || c.BySeverity[findings.High] != 1 {
		t.Errorf("counts %+v", c)
	}
	var term bytes.Buffer
	if err := Terminal(&term, false, 0, Header{Title: "cm"}, list); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"kernel-core 7.3.4-300.fc45  FEDORA-1       not used", "1 open vulnerability · 1 not used"} {
		if !strings.Contains(term.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, term.String())
		}
	}
	var md bytes.Buffer
	if err := Markdown(&md, Header{Title: "cm"}, list); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "1 not used on this host") {
		t.Errorf("summary lacks the not used count:\n%s", md.String())
	}
}

// A host or image scan says what it read and skipped, and gives one line per
// ecosystem in the terminal and the CI summary: its files are hundreds, and
// the HTML report lists them.
func TestScannedHost(t *testing.T) {
	h := Header{Title: "cm",
		Roots: []Root{{Location: "cm", Kind: "host", Read: "/", Skipped: []string{"/home", "/root", "/var/cache", "/var/log"}}},
		Files: []File{
			{Location: "cm", Ecosystem: "go", Path: "/usr/bin/podman", Dir: "/usr/bin", Packages: 126},
			{Location: "cm", Ecosystem: "go", Path: "/usr/bin/buildah", Dir: "/usr/bin", Packages: 125},
			{Location: "cm", Ecosystem: "npm", Path: "/usr/lib/app/node_modules/a/package.json", Dir: "/usr/lib/app/node_modules", Packages: 1},
			{Location: "cm", Ecosystem: "rpm", Path: "/usr/lib/sysimage/rpm/rpmdb.sqlite", Dir: "/usr/lib/sysimage/rpm", Packages: 3126},
		}}
	var b bytes.Buffer
	if err := Terminal(&b, false, 0, h, nil); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, w := range []string{
		"Scanned 4 files · 3,378 packages",
		"host  / · skipped /home, /root, /var/cache and 1 more",
		"rpm  1 file · 3,126 packages",
		"go   2 files · 251 packages",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("terminal lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "podman") || strings.Index(out, "rpm ") > strings.Index(out, "npm ") {
		t.Errorf("terminal lists files, or not rpm first:\n%s", out)
	}
	b.Reset()
	if err := Markdown(&b, h, nil); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	for _, w := range []string{
		"<details><summary>Scanned: 4 files · 3,378 packages</summary>",
		"| host | / | /home, /root, /var/cache, /var/log |",
		"| rpm | 1 | 3,126 |",
		"| go | 2 | 251 |",
	} {
		if !strings.Contains(md, w) {
			t.Errorf("summary lacks %q:\n%s", w, md)
		}
	}
	if strings.Contains(md, "podman") {
		t.Errorf("summary lists files:\n%s", md)
	}
	d := pageDataOf(h, nil, Page{})
	if len(d.Roots) != 1 || d.Roots[0].Read != "/" || len(d.Files) != 4 || d.Files[0].Dir != "/usr/bin" {
		t.Errorf("page roots %+v, files %+v", d.Roots, d.Files)
	}
}

// A release lists the host and sources before images, and counts its
// places in the summary line.
func TestScannedRelease(t *testing.T) {
	h := Header{Title: "shop v1",
		Roots: []Root{
			{Location: "worker", Kind: "image", Read: "registry/shop/worker:v1 · 3f9a0c1b2d4e"},
			{Location: "source", Kind: "source", Read: "shop at commit aaa2dfb"},
		},
		Files: []File{
			{Location: "worker", Ecosystem: "rpm", Path: "/var/lib/rpm/rpmdb.sqlite", Packages: 140},
			{Location: "source", Ecosystem: "npm", Path: "package-lock.json", Packages: 1612},
			// The Containerfile's base image is the worker image read above:
			// its packages count once, from its own files.
			{Location: "source", Ecosystem: "image", Path: "registry/shop/worker:v1", Packages: 140},
		}}
	var b bytes.Buffer
	if err := Terminal(&b, false, 0, h, nil); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "image  1 file") {
		t.Errorf("a base image reference is counted as an ecosystem:\n%s", out)
	}
	if !strings.Contains(out, "Scanned 2 locations · 2 files · 1,752 packages") {
		t.Errorf("terminal lacks the summary:\n%s", out)
	}
	if s, i := strings.Index(out, "shop at commit"), strings.Index(out, "registry/shop/worker"); s < 0 || i < s {
		t.Errorf("the source is not listed before the image:\n%s", out)
	}
	if strings.Contains(out, "package-lock.json") {
		t.Errorf("a release lists files in the terminal:\n%s", out)
	}
}

// The SBOM summary says where each place's SBOM came from.
func TestSBOMSummary(t *testing.T) {
	archived := Root{SBOM: SBOMArchive, Saved: "2026-12-09"}
	for _, c := range []struct {
		roots []Root
		want  string
	}{
		{nil, ""},
		{[]Root{archived}, "SBOM from the archive, saved 2026-12-09"},
		{[]Root{{SBOM: SBOMUnsaved}}, "SBOM taken now, not saved"},
		{[]Root{archived, archived}, "2 SBOMs from the archive"},
		{[]Root{archived, {SBOM: SBOMNew}, {SBOM: SBOMNew}}, "SBOMs: 1 from the archive, 2 taken now and saved"},
	} {
		if got := SBOMSummary(c.roots); got != c.want {
			t.Errorf("SBOMSummary(%+v) = %q, want %q", c.roots, got, c.want)
		}
	}
}

// openInOneImage has golang.org/x/net open in b-svc, where its code is
// linked, but not in a-svc, where govulncheck found it unused, and ws open in
// c-svc: two open vulnerabilities in two images.
func openInOneImage() []findings.Finding {
	net := func(image, reach string) findings.Finding {
		return findings.Finding{Location: image, Ecosystem: "go", Package: "golang.org/x/net", Version: "v0.1.0", ID: "GO-2026-1", Severity: findings.High,
			Shipped: true, Reachability: reach, FixedIn: "v0.2.0", FixState: findings.FixAvailable}
	}
	return []findings.Finding{
		net("a-svc", findings.ReachNotPresent),
		net("b-svc", findings.ReachPresent),
		{Location: "c-svc", Ecosystem: "npm", Package: "ws", Version: "8.0.0", ID: "GHSA-w", Severity: findings.Medium, Shipped: true},
	}
}

// An open row says what its open findings say: their fix, and the places
// where it is open. A first finding that is not affected must not make an
// open vulnerability read as not affected, nor count its image.
func TestOpenRowDescribedByOpenFindings(t *testing.T) {
	list := openInOneImage()
	if c := Count(list); c.Open != 2 || c.Locations != 2 || c.Found != 2 {
		t.Errorf("counts %+v: want 2 open in 2 images, found 2 times", c)
	}
	h := Header{Title: "shop v1", Unit: "images"}
	var term bytes.Buffer
	if err := Terminal(&term, false, 0, h, list); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"golang.org/x/net v0.1.0 → v0.2.0  minor", "go · b-svc  GO-2026-1\n", "2 open vulnerabilities in 2 images"} {
		if !strings.Contains(term.String(), want) {
			t.Errorf("terminal lacks %q:\n%s", want, term.String())
		}
	}
	var md bytes.Buffer
	if err := Markdown(&md, h, list); err != nil {
		t.Fatal(err)
	}
	if want := "| golang.org/x/net v0.1.0 → v0.2.0 | minor | 1 | High | go · b-svc |"; !strings.Contains(md.String(), want) {
		t.Errorf("summary lacks %q:\n%s", want, md.String())
	}
	d := pageDataOf(h, list, Page{})
	var net pageRow
	for _, r := range d.Rows {
		if r.Package == "golang.org/x/net" {
			net = r
		}
	}
	if net.Status != "fixed in v0.2.0" || strings.Join(net.Locations, ",") != "b-svc" || len(net.Found) != 1 || strings.Join(net.Found[0].Where, ",") != "b-svc" || len(net.Findings) != 2 {
		t.Errorf("x/net row: status %q, locations %v, found %+v, %d findings; want b-svc's fix and place, and both findings in Where", net.Status, net.Locations, net.Found, len(net.Findings))
	}
	for _, l := range d.Locations {
		if l.Name == "a-svc" && l.Open != 0 {
			t.Errorf("a-svc counts %d open rows, want 0", l.Open)
		}
	}
	changes := Compare(nil, list, Versions{}, Versions{})
	for _, c := range changes {
		if c.Package == "golang.org/x/net" && (c.Fix != "fixed in v0.2.0" || strings.Join(c.Where, ",") != "b-svc") {
			t.Errorf("diff: x/net fix %q, where %v", c.Fix, c.Where)
		}
	}
}

// An open row takes its advisory from an open finding too.
func TestOpenRowAdvisory(t *testing.T) {
	list := []findings.Finding{
		{Location: "a", Ecosystem: "deb", Package: "curl", Version: "7.0-1", ID: "CVE-2026-9", Severity: findings.High, Advisory: "DSA-1"},
		{Location: "b", Ecosystem: "deb", Package: "curl", Version: "7.0-1", ID: "CVE-2026-9", Severity: findings.High, Advisory: "DSA-2", Shipped: true, FixedIn: "7.0-2", FixState: findings.FixAvailable},
	}
	rs := vulnerabilities(list)
	if len(rs) != 1 || rs[0].advisory != "DSA-2" || rs[0].fix != "fixed in 7.0-2" {
		t.Errorf("rows %+v: want one open row with b's advisory and fix", rs)
	}
}

// The TSV's open column follows the count: a rejected CVE is no open
// finding, so a filter on the column returns what result= counts.
func TestTSVOpen(t *testing.T) {
	f := findings.Finding{Location: "web", Ecosystem: "npm", Package: "qs", Version: "6.0.0", ID: "CVE-2026-8", Severity: findings.Critical, Shipped: true,
		Details: findings.Details{Status: findings.StatusRejected}}
	var b bytes.Buffer
	if err := TSV(&b, []findings.Finding{f}); err != nil {
		t.Fatal(err)
	}
	row := strings.Split(strings.Split(b.String(), "\n")[1], "\t")
	if open := row[slices.Index(TSVHeader, "open")]; open != "false" || Count([]findings.Finding{f}).Open != 0 {
		t.Errorf("open column %q for a rejected CVE; want false, as the count", open)
	}
}

// poison puts an escape sequence that writes to the terminal's clipboard
// (OSC 52), a tab and a C1 control into every exported string of v, so a
// field the printers print and do not clean shows in their output.
func poison(v reflect.Value) {
	const evil = "a\x1b]52;c;ZXZpbA==\x07\tb\u009bc"
	switch v.Kind() {
	case reflect.Pointer:
		poison(v.Elem())
	case reflect.String:
		if v.CanSet() {
			v.SetString(v.String() + evil)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				poison(v.Field(i))
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.String && v.Len() == 0 && v.CanSet() {
			v.Set(reflect.Append(v, reflect.ValueOf("")))
		}
		for i := range v.Len() {
			poison(v.Index(i))
		}
	}
}

// The terminal table, the diff and the CI summary print names and paths
// from scanned files: a control character in them is replaced, so an escape
// sequence cannot act on the terminal or a reader of the log.
func TestPrintersCleanControlCharacters(t *testing.T) {
	h := Header{Roots: []Root{{}}, Files: []File{{Packages: 1}}, ListFiles: true}
	poison(reflect.ValueOf(&h))
	list := sample()
	for i := range list {
		poison(reflect.ValueOf(&list[i]))
	}
	d := Diff{A: h, B: h, Changes: Compare(nil, list, Versions{}, Versions{})}
	poison(reflect.ValueOf(&d))
	for _, color := range []bool{false, true} {
		var term, diff, md bytes.Buffer
		if err := Terminal(&term, color, 0, h, list); err != nil {
			t.Fatal(err)
		}
		if err := DiffTerminal(&diff, color, 0, d); err != nil {
			t.Fatal(err)
		}
		if err := Markdown(&md, h, list); err != nil {
			t.Fatal(err)
		}
		for name, out := range map[string]string{"terminal": term.String(), "diff": diff.String(), "summary": md.String()} {
			if strings.Contains(out, "\x1b]52") || strings.ContainsAny(out, "\x07\t\u009b") {
				t.Errorf("%s (colour %v) prints a control character from the data:\n%q", name, color, out)
			}
			if !color && strings.ContainsFunc(out, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) {
				t.Errorf("%s prints a control character:\n%q", name, out)
			}
		}
	}
	var tsv bytes.Buffer
	if err := TSV(&tsv, list); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(tsv.String(), "\x1b\x07\u009b") || strings.Count(tsv.String(), "\t") != (len(list)+1)*(len(TSVHeader)-1) {
		t.Errorf("TSV holds control characters from the data:\n%q", tsv.String())
	}
}

// A package an RPM installs names the RPM: its upstream fix reaches the image
// only with an update of the RPM, so it has no fix route and does not count
// as fixable.
func TestRPMInstalledPackage(t *testing.T) {
	f := findings.Finding{
		Ecosystem: "npm", Package: "tar", Version: "7.5.11", ID: "CVE-2026-59873", Severity: findings.Critical,
		FixState: findings.FixAvailable, FixedIn: "7.5.19", Shipped: true, Matchers: []string{findings.MatcherGrype},
		Paths: []string{"/usr/lib/node_modules_22/npm/node_modules/tar/package.json"}, RPM: "nodejs22-npm",
	}
	if got, want := fixText(f), "in RPM nodejs22-npm, fixed upstream in 7.5.19"; got != want {
		t.Errorf("fixText = %q, want %q", got, want)
	}
	if got := fixRoute(f); got != "" {
		t.Errorf("fixRoute = %q, want none", got)
	}
	if c := Count([]findings.Finding{f}); c.Open != 1 || c.Fixable != 0 {
		t.Errorf("Count = %+v, want 1 open, 0 fixable", c)
	}
	var b bytes.Buffer
	if err := TSV(&b, []findings.Finding{f}); err != nil {
		t.Fatal(err)
	}
	row := strings.Split(strings.Split(b.String(), "\n")[1], "\t")
	if col := slices.Index(TSVHeader, "rpm"); row[col] != "nodejs22-npm" || row[slices.Index(TSVHeader, "fixable")] != "false" {
		t.Errorf("rpm %q, fixable %q: want nodejs22-npm, and not fixable by the product", row[col], row[slices.Index(TSVHeader, "fixable")])
	}
	f.FixState, f.FixedIn = findings.FixNone, ""
	if got, want := fixText(f), "in RPM nodejs22-npm, no fix yet"; got != want {
		t.Errorf("fixText = %q, want %q", got, want)
	}
}
