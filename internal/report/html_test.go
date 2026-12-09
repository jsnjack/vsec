package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/findings"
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
	if r := byPkg["jest GHSA-x"]; r.State != "not-shipped" || r.Fixable {
		t.Errorf("jest row: %+v", r)
	}
	if r := byPkg["golang.org/x/net GO-2026-1"]; r.State != "not-affected" {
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
	if d.Counts.Open != 4 || d.Counts.KEV != 1 || d.Counts.BySeverity["high"] != 2 || d.Generated != "2026-11-02 03:00 UTC" {
		t.Errorf("counts %+v, generated %q", d.Counts, d.Generated)
	}
	var names []string
	for _, l := range d.Locations {
		names = append(names, l.Label)
	}
	// worker has the only known exploited finding, so it comes first.
	if strings.Join(names, ",") != "worker,web,api,source files" {
		t.Errorf("locations in order %v", names)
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
	if !strings.Contains(page, "<title>&lt;b&gt;app&lt;/b&gt; v1 · secscan</title>") {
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

// The page rates each row with the policy: its priority with the reasons, the
// cheapest fix, the earliest deadline, and the vulnerability's details.
func TestPagePriority(t *testing.T) {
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
	if lodash.Priority != "act-now" || strings.Join(lodash.Reasons, " · ") != "known exploited, in ransomware · EPSS 40% · internet-facing" {
		t.Errorf("lodash priority %s %q", lodash.Priority, lodash.Reasons)
	}
	if lodash.FixRoute != routePatch || lodash.FixDate != "2026-11-09" {
		t.Errorf("lodash fix route %q, fix date %q", lodash.FixRoute, lodash.FixDate)
	}
	// Seen 20 days ago with 15 days to fix high findings: overdue since
	// 2026-12-04 in gateway; worker saw it today.
	if lodash.Due != "2026-12-04" || lodash.DueDays != -5 || !lodash.Overdue {
		t.Errorf("lodash due %q in %d days, overdue %v", lodash.Due, lodash.DueDays, lodash.Overdue)
	}
	if f := lodash.Findings; len(f) != 2 || f[0].Priority != "act-now" || f[0].Exposure != "internet" || f[1].Priority != "next-release" || f[1].Due != "2026-12-24" {
		t.Errorf("lodash findings %+v", f)
	}
	x := lodash.Details
	if x.Attack != "network, no login, no user interaction" || x.Impact != "reads data, changes data, stops the service" ||
		strings.Join(x.CWEs, ",") != "CWE-1321 Prototype pollution" || x.Percentile != 0.98 || x.KEVAdded != "2026-03-01" || !x.Ransomware {
		t.Errorf("lodash details %+v", x)
	}
	curl := byPkg["curl"]
	if curl.Priority != "track" || curl.FixRoute != routeRebuild || curl.Due != "2027-02-17" || curl.Overdue {
		t.Errorf("curl: priority %s, route %q, due %q, overdue %v", curl.Priority, curl.FixRoute, curl.Due, curl.Overdue)
	}
	if jest := byPkg["jest"]; jest.Priority != "not-affected" || jest.Due != "" || jest.FixRoute != "" {
		t.Errorf("jest: priority %s, due %q, route %q", jest.Priority, jest.Due, jest.FixRoute)
	}
	if c := d.Counts; c.ByPriority["act-now"] != 1 || c.ByPriority["next-release"] != 1 || c.ByPriority["track"] != 1 || c.Overdue != 1 {
		t.Errorf("counts by priority %v, overdue %d", c.ByPriority, c.Overdue)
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
