package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

// The page's data says what each row stands for: its state, every id with a
// link, the inventories it was found in and when each finding was first seen.
func TestPageData(t *testing.T) {
	list := sample()
	list = append(list, findings.Finding{Location: "web", Ecosystem: "rpm", Package: "openssl", Version: "3.2.1-1.fc44", ID: "CVE-2026-1",
		Aliases: []string{"GHSA-aaaa"}, Advisory: "FEDORA-2026-aa", Severity: findings.High, Shipped: true, FixedIn: "3.2.2-1.fc44", FixState: findings.FixAvailable, Paths: []string{"/usr/lib64/libssl.so"}})
	list[len(list)-1].Location = "api"
	seen := time.Date(2026, 11, 2, 3, 0, 0, 0, time.UTC)
	d := pageDataOf(Header{Title: "app v1", Unit: "locations"}, list, Page{Generated: seen, FirstSeen: map[string]time.Time{list[0].Key(): seen}})
	byPkg := map[string]pageRow{}
	for _, r := range d.Rows {
		byPkg[r.Package+" "+r.ID] = r
	}
	openssl := byPkg["openssl CVE-2026-1"]
	if openssl.State != "open" || !openssl.Fixable || openssl.Advisory != "FEDORA-2026-aa" || openssl.Status != "fixed in 3.2.2-1.fc44" {
		t.Errorf("openssl row: %+v", openssl)
	}
	if strings.Join(openssl.IDs, " ") != "CVE-2026-1 CVE-2026-2 GHSA-aaaa" || strings.Join(openssl.Locations, " ") != "api web" {
		t.Errorf("openssl ids %v, locations %v", openssl.IDs, openssl.Locations)
	}
	if len(openssl.Findings) != 3 || openssl.Findings[0].FirstSeen != "2026-11-02" || openssl.Findings[1].FirstSeen != "" {
		t.Errorf("openssl findings: %+v", openssl.Findings)
	}
	if openssl.Affected != "unknown" {
		t.Errorf("openssl row: affected %q, want unknown: an RPM has no code check", openssl.Affected)
	}
	if r := byPkg["jest GHSA-x"]; r.State != "not-shipped" || r.Fixable || r.Affected != "not-shipped" {
		t.Errorf("jest row: %+v", r)
	}
	if r := byPkg["golang.org/x/net GO-2026-1"]; r.State != "not-affected" || r.Affected != "unused" {
		t.Errorf("x/net row: %+v", r)
	}
	if r := byPkg["golang.org/x/text CVE-2026-3"]; !r.KEV || r.State != "open" {
		t.Errorf("x/text row: %+v", r)
	}
	for _, id := range []string{"CVE-2026-1", "GHSA-aaaa", "FEDORA-2026-aa", "GO-2026-1"} {
		if d.URLs[id] != URL(id) {
			t.Errorf("no link for %s: %v", id, d.URLs)
		}
	}
	// The cards count rows, as the table does: openssl in web and api is one
	// open row.
	if c := d.Counts; c.Open != 2 || c.Locations != 3 || c.KEV != 1 || c.BySeverity["high"] != 1 || d.Generated != "2026-11-02 03:00 UTC" {
		t.Errorf("counts %+v, generated %q", d.Counts, d.Generated)
	}
	var names []string
	for _, l := range d.Locations {
		names = append(names, l.Label)
	}
	// worker has the only known exploited row, so it comes first; web and
	// api have the same one row.
	if strings.Join(names, ",") != "worker,api,web,repository files" {
		t.Errorf("locations in order %v", names)
	}
	if web := d.Locations[2]; web.Open != 1 || web.BySeverity["high"] != 1 || web.BySeverity["medium"] != 0 {
		t.Errorf("web: %d open, by severity %v; want openssl's one row, as the table filtered to web shows", web.Open, web.BySeverity)
	}
	if k := d.Locations[3].Kind; k != "repo" {
		t.Errorf("repository files: kind %q, want repo", k)
	}
}

// A row lists where it was found by kind of scan: the repository's files
// first, then images.
func TestPageFound(t *testing.T) {
	src := findings.Finding{Location: "source", Ecosystem: "go-module", Package: "golang.org/x/net", Version: "v0.1.0", ID: "CVE-2026-5",
		Severity: findings.High, Shipped: true, Paths: []string{"/src/proxy/go.mod"}}
	img := src
	img.Location, img.Inventory, img.Paths = "proxy", "image:sha256:aa", []string{"/usr/bin/proxy"}
	d := pageDataOf(Header{Title: "shop v5"}, []findings.Finding{img, src}, Page{Generated: time.Now()})
	if len(d.Rows) != 1 {
		t.Fatalf("rows %d, want 1", len(d.Rows))
	}
	r := d.Rows[0]
	if strings.Join(r.Kinds, " ") != "repo image" || len(r.Found) != 2 ||
		r.Found[0].Kind != "repo" || strings.Join(r.Found[0].Where, " ") != "src/proxy/go.mod" ||
		r.Found[1].Kind != "image" || strings.Join(r.Found[1].Where, " ") != "proxy" {
		t.Errorf("kinds %v, found %+v; want the go.mod as repo, then the image", r.Kinds, r.Found)
	}
}

func TestFoundKind(t *testing.T) {
	cases := []struct {
		f     findings.Finding
		kinds map[string]string
		want  string
	}{
		{findings.Finding{Location: "source"}, nil, "repo"},
		{findings.Finding{Location: "proxy", Inventory: "image:sha256:aa"}, nil, "image"},
		{findings.Finding{Location: "app.tar", Inventory: "artifact:sha256:bb"}, nil, "file"},
		{findings.Finding{Location: "app-bin"}, map[string]string{"app-bin": "artifact"}, "file"},
		{findings.Finding{Location: "proxy"}, map[string]string{"proxy": "image"}, "image"},
	}
	for _, c := range cases {
		if got := foundKind(c.f, c.kinds); got != c.want {
			t.Errorf("foundKind(%s, %q) = %q, want %q", c.f.Location, c.f.Inventory, got, c.want)
		}
	}
}

// Package names come from scanned files: none of them may end the script
// element that holds the data or become markup.
func TestHTMLEscapesData(t *testing.T) {
	list := []findings.Finding{{Location: "</script><script>alert(1)</script>", Ecosystem: "npm", Package: "<img src=x onerror=alert(1)>",
		Version: "1.0.0", ID: "CVE-2026-1", Severity: findings.High, Shipped: true}}
	var b bytes.Buffer
	if err := HTML(&b, Header{Title: "<b>app</b> v1"}, list, Page{Generated: time.Unix(0, 0)}); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	if strings.Count(page, "</script>") != 2 || strings.Contains(page, "<img") || strings.Contains(page, "<b>app") {
		t.Fatalf("data escaped its element:\n%s", page[:min(len(page), 600)])
	}
	if !strings.Contains(page, "<title>&lt;b&gt;app&lt;/b&gt; v1 · vsec</title>") {
		t.Error("the title is not escaped")
	}
	m := regexp.MustCompile(`const DATA = (.*);</script>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no data in the page")
	}
	var d pageData
	if err := json.Unmarshal([]byte(m[1]), &d); err != nil {
		t.Fatalf("data is not JSON: %v", err)
	}
	if len(d.Rows) != 1 || d.Rows[0].Package != "<img src=x onerror=alert(1)>" {
		t.Errorf("rows %+v", d.Rows)
	}
}

// The page applies the policy to each row: the cheapest fix, the earliest
// deadline, each location's exposure, and the vulnerability's details.
func TestPagePolicy(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	seen := now.AddDate(0, 0, -20)
	kev := findings.Finding{Inventory: "image:gw", Location: "gateway", Ecosystem: "npm", Package: "lodash", Version: "4.17.20", ID: "CVE-2026-1", Severity: findings.High,
		Shipped: true, KEV: true, EPSS: 0.4, FixedIn: "4.17.21", FixState: findings.FixAvailable, FixDate: now.AddDate(0, 0, -30),
		Details: findings.Details{CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSSScore: 9.8, CWEs: []string{"CWE-1321", "NVD-CWE-noinfo"},
			EPSSPercentile: 0.98, KEVAdded: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), Ransomware: true}}
	internal := kev
	internal.Inventory, internal.Location = "image:wk", "worker"
	local := findings.Finding{Inventory: "image:wk", Location: "worker", Ecosystem: "rpm", Package: "curl", Version: "8.1.0-1.fc44", ID: "CVE-2026-2", Severity: findings.Medium,
		Shipped: true, FixedIn: "8.1.0-2.fc44", FixState: findings.FixAvailable,
		Details: findings.Details{CVSS: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}}
	dev := findings.Finding{Location: "gateway", Ecosystem: "npm", Package: "jest", Version: "29.0.0", ID: "GHSA-x", Severity: findings.Critical, KEV: true}
	list := []findings.Finding{kev, internal, local, dev}
	policy := findings.Policy{EPSS: 0.1, Deadlines: map[findings.Severity]int{findings.High: 15, findings.Medium: 90},
		Exposure: map[string]string{"gateway": findings.ExposureInternet, "*": findings.ExposureInternal}}
	page := Page{Generated: now, Policy: policy, FirstSeen: map[string]time.Time{kev.Key(): seen, internal.Key(): now, local.Key(): seen}}
	d := pageDataOf(Header{Title: "app v1", Unit: "locations"}, list, page)
	byPkg := map[string]pageRow{}
	for _, r := range d.Rows {
		byPkg[r.Package] = r
	}
	lodash := byPkg["lodash"]
	if lodash.FixRoute != routePatch || lodash.FixDate != "2026-11-09" {
		t.Errorf("lodash fix route %q, fix date %q", lodash.FixRoute, lodash.FixDate)
	}
	// Seen 20 days ago with 15 days to fix high findings: overdue since
	// 2026-12-04 in gateway; worker saw it today.
	if lodash.Due != "2026-12-04" || lodash.DueDays != -5 || !lodash.Overdue {
		t.Errorf("lodash due %q in %d days, overdue %v", lodash.Due, lodash.DueDays, lodash.Overdue)
	}
	if f := lodash.Findings; len(f) != 2 || f[0].Exposure != "internet" || f[1].Exposure != "internal" || f[1].Due != "2026-12-24" {
		t.Errorf("lodash findings %+v", f)
	}
	x := lodash.Details
	if x.Access != "remote, unauthenticated" || strings.Join(x.CIA, "/") != "high/high/high" || len(x.Conditions) != 0 ||
		strings.Join(x.CWEs, ",") != "CWE-1321 Prototype pollution" || x.Percentile != 0.98 || x.KEVAdded != "2026-03-01" || !x.Ransomware {
		t.Errorf("lodash details %+v", x)
	}
	curl := byPkg["curl"]
	if curl.FixRoute != routeRebuild || curl.Due != "2027-02-17" || curl.Overdue {
		t.Errorf("curl: route %q, due %q, overdue %v", curl.FixRoute, curl.Due, curl.Overdue)
	}
	if jest := byPkg["jest"]; jest.State != "not-shipped" || jest.Due != "" || jest.FixRoute != "" {
		t.Errorf("jest: state %s, due %q, route %q", jest.State, jest.Due, jest.FixRoute)
	}
	if c := d.Counts; c.Overdue != 1 {
		t.Errorf("overdue %d, want 1", c.Overdue)
	}
	if d.Policy.EPSS != 0.1 || d.Policy.Deadlines["high"] != 15 || d.Policy.Exposure["gateway"] != "internet" {
		t.Errorf("policy %+v", d.Policy)
	}
	for _, l := range d.Locations {
		if want := map[string]string{"gateway": "internet", "worker": "internal"}[l.Name]; l.Exposure != want {
			t.Errorf("location %s exposure %q, want %q", l.Name, l.Exposure, want)
		}
	}
}

// The page has one row per vulnerability, so each shows its own impact, and
// one row for the binary packages of one source package, which one update
// fixes. Each row names the version to upgrade to and what an attack does.
func TestPageRows(t *testing.T) {
	deb := func(pkg, id string) findings.Finding {
		return findings.Finding{Location: "nginx", Ecosystem: "deb", Package: pkg, Version: "7.74.0-1.3+deb11u1", ID: id, Severity: findings.Critical,
			Shipped: true, FixState: findings.FixAvailable, FixedIn: "7.74.0-1.3+deb11u10", Paths: []string{"/var/lib/dpkg/status"}}
	}
	curl, libcurl := deb("curl", "CVE-2023-38545"), deb("libcurl4", "CVE-2023-38545")
	libcurl.SourcePackage = "curl"
	libcurl.SeverityFrom = "Debian" // curl's finding names no rater
	curl.Details = findings.Details{Description: "SOCKS5 heap overflow.", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSSScore: 9.8}
	noFix := func(id, cvss string) findings.Finding {
		return findings.Finding{Location: "source", Ecosystem: "go", Package: "github.com/blakesmith/ar", Version: "v0.0.0-20190502131153-809d4375e1fb",
			ID: id, Severity: findings.High, Shipped: true, FixState: findings.FixNone, Reachability: findings.ReachCalled, Details: findings.Details{CVSS: cvss, Description: id}}
	}
	dos, leak := noFix("GO-2026-6905", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"), noFix("GO-2026-7000", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
	lib := findings.Finding{Location: "source", Ecosystem: "python", Package: "jinja2", Version: "3.1.2", ID: "CVE-2026-9", Severity: findings.Medium,
		Shipped: true, FixState: findings.FixAvailable, FixedIn: "4.0.1, 3.1.4"}
	rejected := findings.Finding{Location: "source", Ecosystem: "python", Package: "jinja2", Version: "3.1.2", ID: "CVE-2026-10", Severity: findings.High,
		Shipped: true, FixState: findings.FixNone, Details: findings.Details{Status: findings.StatusRejected}}
	list := []findings.Finding{curl, libcurl, dos, leak, lib, rejected}

	d := pageDataOf(Header{Title: "app"}, list, Page{Generated: time.Unix(0, 0), Policy: findings.DefaultPolicy()})
	byID := map[string]pageRow{}
	for _, r := range d.Rows {
		byID[r.ID] = r
	}
	if len(d.Rows) != 5 {
		t.Fatalf("got %d rows, want curl and libcurl4 together and each vulnerability without a fix apart", len(d.Rows))
	}
	c := byID["CVE-2023-38545"]
	if c.Package != "curl" || strings.Join(c.Packages, ",") != "libcurl4" || c.FixTo != "7.74.0-1.3+deb11u10" || c.FixRoute != routeRebuild || len(c.Findings) != 2 {
		t.Errorf("curl row: package %s %v, fix %s by %s, %d findings", c.Package, c.Packages, c.FixTo, c.FixRoute, len(c.Findings))
	}
	if c.Details.Access != "remote, unauthenticated" || strings.Join(c.Details.CIA, "/") != "high/high/high" || c.Details.Description != "SOCKS5 heap overflow." {
		t.Errorf("curl details: %+v", c.Details)
	}
	if r := byID["CVE-2023-38545"]; r.SeverityFrom != "Debian" {
		t.Errorf("curl row: severity from %q, want Debian, libcurl4's rater", r.SeverityFrom)
	}
	if r := byID["GO-2026-6905"]; strings.Join(r.Details.CIA, "/") != "none/none/high" || r.Reach != findings.ReachCalled || r.Affected != "called" || r.Status != "no fix yet" {
		t.Errorf("denial of service row: cia %v, reach %q, status %q", r.Details.CIA, r.Reach, r.Status)
	}
	if r := byID["GO-2026-7000"]; r.Details.Description != "GO-2026-7000" || r.Details.Access != "remote, needs login" {
		t.Errorf("disclosure row took another vulnerability's details: %+v", r.Details)
	}
	if r := byID["CVE-2026-9"]; r.FixRoute != routePatch || r.FixTo != "3.1.4" {
		t.Errorf("jinja2: fix %s by %s, want 3.1.4 by patch", r.FixTo, r.FixRoute)
	}
	if r := byID["CVE-2026-10"]; r.State != "not-affected" || r.Status != "CVE rejected" || r.Affected != "rejected" {
		t.Errorf("rejected CVE: state %s, status %q, affected %q; want not affected", r.State, r.Status, r.Affected)
	}

	// A vulnerability no Fedora update fixes yet says who names it.
	rpm := findings.Finding{Location: "web", Ecosystem: "rpm", Package: "openssl-libs", Version: "1:3.5.9-1.fc44", SourcePackage: "openssl", ID: "CVE-2026-107494",
		Severity: findings.High, Shipped: true, FixState: findings.FixNone, Data: findings.DataFedora,
		NoDistroFix: "Fedora 46 fixed it in openssl-4.0.4-1.fc46", FixedUpstream: "3.5.10"}
	unfixed := pageDataOf(Header{Title: "app"}, []findings.Finding{rpm}, Page{Generated: time.Unix(0, 0), Policy: findings.DefaultPolicy()}).Rows
	if len(unfixed) != 1 || unfixed[0].Status != "no Fedora fix yet, fixed upstream in 3.5.10" || unfixed[0].NoDistroFix != rpm.NoDistroFix ||
		unfixed[0].FixTo != "" || unfixed[0].State != "open" {
		t.Errorf("no Fedora fix yet: %+v", unfixed)
	}
	bySeverity := 0
	for _, n := range d.Counts.BySeverity {
		bySeverity += n
	}
	if c := d.Counts; c.Rejected != 1 || c.Open != 4 || bySeverity != 4 {
		t.Errorf("counts: rejected %d, open %d, %d by severity; want 4 open rows: curl with libcurl4 once, the rejected CVE left out", c.Rejected, c.Open, bySeverity)
	}
	// The terminal table still keeps the vulnerabilities without a fix in one row.
	if n := len(rows(list)); n != 5 {
		t.Errorf("terminal rows = %d, want curl, libcurl4, jinja2 and one row of each severity without a fix", n)
	}
}

func TestVersionStep(t *testing.T) {
	cases := []struct{ installed, fixed, want string }{
		{"1.4.2", "1.4.5", routePatch},
		{"v1.4.2", "v1.6.0", routeMinor},
		{"1.4.2", "2.0.1", routeMajor},
		{"go1.25.3", "go1.25.5", routePatch},
		{"2:1.35-9.el10", "2:1.36-1.el10", routeMinor},
		{"4.17", "4.17.21", routePatch},
		{"2.0.0", "1.9.9", routeUpgrade},
		{"latest", "1.0", routeUpgrade},
	}
	for _, c := range cases {
		if got := versionStep(c.installed, c.fixed); got != c.want {
			t.Errorf("versionStep(%q, %q) = %q, want %q", c.installed, c.fixed, got, c.want)
		}
	}
	// Of several fixed versions, the nearest one counts.
	f := findings.Finding{Ecosystem: "python", Version: "3.1.2", Shipped: true, FixState: findings.FixAvailable, FixedIn: "4.0.1, 3.1.4"}
	if got := fixRoute(f); got != routePatch {
		t.Errorf("fixRoute with two fixes = %q, want patch", got)
	}
	f.FixedIn = "3.1.3-0.20260101000000-0123456789ab"
	f.Ecosystem = "go"
	if got := fixRoute(f); got != "" {
		t.Errorf("fixRoute with only a pseudo-version = %q, want none", got)
	}
}

// A row says how strongly the product is affected, from its strongest
// evidence: a call beats a linked function, which beats no check at all.
func TestAffectedOf(t *testing.T) {
	cases := []struct {
		row  pageRow
		want string
	}{
		{pageRow{State: "open", Reach: findings.ReachCalled}, "called"},
		{pageRow{State: "open", Reach: findings.ReachPresent}, "linked"},
		{pageRow{State: "open"}, "unknown"},
		{pageRow{State: "not-shipped", Reach: findings.ReachCalled}, "not-shipped"},
		{pageRow{State: "not-affected"}, "unused"},
		{pageRow{State: "not-affected", Details: pageDetails{Status: findings.StatusRejected}}, "rejected"},
	}
	for _, c := range cases {
		if got := affectedOf(c.row); got != c.want {
			t.Errorf("affectedOf(state %s, reach %q, status %q) = %q, want %q", c.row.State, c.row.Reach, c.row.Details.Status, got, c.want)
		}
	}
}

// The page holds every row and opens with the ecosystems of --ecosystem
// selected, so a reader can clear the filter.
func TestPageEcosystems(t *testing.T) {
	d := pageDataOf(Header{Title: "app v1", Ecosystems: []string{"rpm"}, HiddenOpen: 1}, sample(), Page{})
	if strings.Join(d.Ecosystems, ",") != "rpm" {
		t.Errorf("ecosystems %v, want rpm", d.Ecosystems)
	}
	if len(d.Rows) != 4 {
		t.Errorf("%d rows, want all 4 of every ecosystem", len(d.Rows))
	}
	data, err := json.Marshal(pageDataOf(Header{Title: "app"}, sample(), Page{}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"ecosystems"`) {
		t.Error("a page without --ecosystem names ecosystems to open with")
	}
}

// On the page, a row whose findings nothing uses has its own state, with the
// reason, and a host's findings are found in "host".
func TestPageNotUsed(t *testing.T) {
	list := []findings.Finding{
		{Location: "cm", Ecosystem: "rpm", Package: "kernel-core", Version: "7.3.4-300.fc45", ID: "FEDORA-1", Severity: findings.High, Shipped: true, Unused: "installed, not running: kernel 7.3.6-300.fc45.x86_64 runs"},
		{Location: "cm", Ecosystem: "rpm", Package: "kernel-core", Version: "7.3.6-300.fc45", ID: "FEDORA-1", Severity: findings.High, Shipped: true},
	}
	d := pageDataOf(Header{Title: "cm"}, list, Page{Kinds: map[string]string{"cm": "host"}})
	byVersion := map[string]pageRow{}
	for _, r := range d.Rows {
		byVersion[r.Version] = r
	}
	old := byVersion["7.3.4-300.fc45"]
	if old.State != "not-used" || old.Affected != "not-used" || old.Status != "not used: installed, not running: kernel 7.3.6-300.fc45.x86_64 runs" {
		t.Errorf("row of the kernel that does not run: %+v", old)
	}
	if r := byVersion["7.3.6-300.fc45"]; r.State != "open" || strings.Join(r.Kinds, ",") != "host" {
		t.Errorf("row of the running kernel: state %q, kinds %v", r.State, r.Kinds)
	}
	if d.Counts.Open != 1 || d.Counts.NotUsed != 1 || d.Counts.Rejected != 0 {
		t.Errorf("counts %+v", d.Counts)
	}
}

// Images whose names end the same get labels that tell them apart, and the
// Where table has the same order on every run, also among equal locations.
func TestLocationLabels(t *testing.T) {
	got := labels([]string{"quay.io/a/web:1", "registry.example.com/b/web:1", "registry.example.com/c/api:1", "source",
		"web:1", "x.example.com/shop/web:1", "y.example.com/shop/web:1", "quay.io/f/db@sha256:aa", "quay.io/f/db@sha256:bb"})
	want := map[string]string{
		"quay.io/a/web:1": "a/web:1", "registry.example.com/b/web:1": "b/web:1", "registry.example.com/c/api:1": "api:1", "source": "source",
		"web:1": "web:1", "x.example.com/shop/web:1": "x.example.com/shop/web:1", "y.example.com/shop/web:1": "y.example.com/shop/web:1",
		"quay.io/f/db@sha256:aa": "quay.io/f/db@sha256:aa", "quay.io/f/db@sha256:bb": "quay.io/f/db@sha256:bb",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("labels = %v, want %v", got, want)
	}

	var list []findings.Finding
	for _, image := range []string{"quay.io/a/web:1", "registry.example.com/b/web:1", "registry.example.com/c/api:1", "registry.example.com/d/api:1"} {
		list = append(list, findings.Finding{Location: image, Ecosystem: "npm", Package: "ws", Version: "8.0.0", ID: "GHSA-w", Severity: findings.Medium, Shipped: true})
	}
	order := func() string {
		var names []string
		for _, l := range pageDataOf(Header{Title: "shop"}, list, Page{}).Locations {
			names = append(names, l.Label)
		}
		return strings.Join(names, ",")
	}
	if first := order(); first != "a/web:1,b/web:1,c/api:1,d/api:1" {
		t.Errorf("locations %s", first)
	}
	for range 20 {
		if o := order(); o != "a/web:1,b/web:1,c/api:1,d/api:1" {
			t.Fatalf("locations in another order: %s", o)
		}
	}
	var term bytes.Buffer
	if err := Terminal(&term, false, 0, Header{Title: "shop"}, list[:2]); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(term.String(), "npm · a/web:1, b/web:1") {
		t.Errorf("terminal does not tell the images apart:\n%s", term.String())
	}
}

// The Packages section keeps each package version once, with the places and
// files it was read from, and counts the open rows of the table that name it.
func TestPackagesOf(t *testing.T) {
	rpmdb := "/usr/lib/sysimage/rpm/rpmdb.sqlite"
	pkgs := []Installed{
		{Location: "web", Ecosystem: "rpm", Name: "openssl-libs", Version: "1:3.5.9-1.fc44", Files: []string{rpmdb}},
		{Location: "api", Ecosystem: "rpm", Name: "openssl-libs", Version: "1:3.5.9-1.fc44", Files: []string{rpmdb}},
		{Location: "web", Ecosystem: "npm", Name: "jest", Version: "29.0.0", Files: []string{"/app/package-lock.json"}, Dev: true},
		{Location: "api", Ecosystem: "npm", Name: "jest", Version: "29.0.0", Files: []string{"/app/package-lock.json"}},
		{Location: "web", Ecosystem: "npm", Name: "semver", Version: "7.6.0", RPM: "nodejs22-npm", Files: []string{"/usr/lib/node_modules/npm/node_modules/semver/package.json"}},
		{Location: "web", Ecosystem: "binary", Name: "tool", Version: "0:1.0"},
	}
	rows := []pageRow{
		{Ecosystem: "rpm", Package: "openssl-devel", Packages: []string{"openssl-libs"}, Version: "1:3.5.9-1.fc44", State: "open"},
		{Ecosystem: "rpm", Package: "openssl-libs", Version: "1:3.5.9-1.fc44", State: "open"},
		{Ecosystem: "rpm", Package: "openssl-libs", Version: "1:3.5.9-1.fc44", State: "not-affected"},
		{Ecosystem: "npm", Package: "jest", Version: "29.0.0", State: "not-shipped"},
	}
	p := packagesOf(pkgs, rows)
	if !slices.Equal(p.Places, []string{"web", "api"}) || len(p.Files) != 3 {
		t.Fatalf("places %q, files %q", p.Places, p.Files)
	}
	var got []string
	for _, r := range p.Rows {
		var at []string
		for _, a := range r.At {
			f := "none"
			if a[1] >= 0 {
				f = p.Files[a[1]]
			}
			at = append(at, p.Places[a[0]]+" "+f)
		}
		got = append(got, fmt.Sprintf("%s %s %s open=%d dev=%v rpm=%s at=%s", r.Ecosystem, r.Name, r.Version, r.Open, r.Dev, r.RPM, strings.Join(at, ",")))
	}
	want := []string{
		"npm jest 29.0.0 open=0 dev=false rpm= at=web /app/package-lock.json,api /app/package-lock.json",
		"rpm openssl-libs 1:3.5.9-1.fc44 open=2 dev=false rpm= at=web " + rpmdb + ",api " + rpmdb,
		"npm semver 7.6.0 open=0 dev=false rpm=nodejs22-npm at=web /usr/lib/node_modules/npm/node_modules/semver/package.json",
		"binary tool 1.0 open=0 dev=false rpm= at=web none",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if packagesOf(nil, rows) != nil {
		t.Error("a page without packages has a Packages section")
	}
}
