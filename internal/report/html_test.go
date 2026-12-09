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
