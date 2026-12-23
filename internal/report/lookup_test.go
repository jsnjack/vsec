package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

func record(location, pkg, id string, aliases ...string) findings.Record {
	return findings.Record{Finding: findings.Finding{Location: location, Ecosystem: "npm", Package: pkg, Version: "1.0.0", ID: id, Aliases: aliases},
		Source: "GitHub", Range: "<0.9.0"}
}

// Records join into one vulnerability by their aliases, but a
// distribution's advisory that names several CVEs joins none: it belongs to
// the vulnerability of each CVE it names.
func TestGroupVulns(t *testing.T) {
	g := groupVulns([]findings.Record{
		record("web", "qs", "GHSA-aaaa-bbbb-cccc", "CVE-2026-1"),
		record("web", "qs", "CVE-2026-1"),
		record("web", "ws", "CVE-2026-2"),
		record("web", "zlib", "ALSA-2026:1", "CVE-2026-1", "CVE-2026-2"),
	}, []findings.SetAside{{Finding: findings.Finding{Location: "web", Ecosystem: "npm", Package: "ws", ID: "GO-2026-2", Aliases: []string{"CVE-2026-2"}}}})
	var got [][]string
	for _, v := range g.list {
		got = append(got, v.ids)
	}
	want := [][]string{{"CVE-2026-1", "GHSA-aaaa-bbbb-cccc"}, {"CVE-2026-2", "GO-2026-2"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vulnerabilities %q, want %q", got, want)
	}
	if g.of["ALSA-2026:1"] != nil {
		t.Error("the advisory of two CVEs is a vulnerability of its own")
	}
	if one, two := g.of["CVE-2026-1"], g.of["CVE-2026-2"]; len(one.records) != 3 || len(two.records) != 2 || len(two.aside) != 1 {
		t.Errorf("records %d and %d, set aside %d: want the advisory in both vulnerabilities", len(one.records), len(two.records), len(two.aside))
	}
}

// The page answers only for vulnerabilities no row shows, names places by
// index, and unpacks to what lookupOf gives.
func TestPackedLookup(t *testing.T) {
	p := Page{
		Kinds:   map[string]string{"api": "image", "web": "image"},
		Data:    time.Date(2026, 12, 14, 11, 19, 0, 0, time.UTC),
		Records: []findings.Record{record("web", "qs", "CVE-2026-1"), record("api", "qs", "CVE-2026-1"), record("web", "ws", "GHSA-aaaa-bbbb-cccc", "CVE-2026-2")},
	}
	list := []findings.Finding{{Location: "web", Ecosystem: "npm", Package: "ws", Version: "1.0.0", ID: "CVE-2026-2", Shipped: true}}
	packed, err := packedLookup(p, list, "images")
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(packed)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	var got pageLookup
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := pageLookup{Data: "2026-12-14 11:19 UTC", Places: []string{"api", "web"}, Vulns: []pageVuln{{
		IDs: []string{"CVE-2026-1"},
		Entries: []pageEvidence{{Verdict: VerdictFixed, Packages: []string{"qs"}, Version: "1.0.0",
			Lines: []string{"GitHub: affected <0.9.0"}, Places: []int{0, 1}}},
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("lookup %+v\nwant %+v", got, want)
	}
	if packed, err := packedLookup(Page{Kinds: p.Kinds}, list, "images"); packed != "" || err != nil {
		t.Errorf("a scan without evidence packs %q, %v", packed, err)
	}
}

// Each answer says what the vulnerability is: its severity and who rated
// it, and the page that explains it, NVD's unless another is given. The
// description stays out where the answer is that no version is in range.
func TestLookupDescribes(t *testing.T) {
	undecided := record("web", "qs", "CVE-2026-1")
	undecided.Undecided = true
	p := Page{Kinds: map[string]string{"web": "image"}, Records: []findings.Record{undecided, record("web", "ws", "GHSA-aaaa-bbbb-cccc", "CVE-2026-2")}}
	p.Describe = func(fs []findings.Finding) error {
		for i := range fs {
			fs[i].Severity, fs[i].SeverityFrom = findings.Medium, "Red Hat"
			fs[i].Details = findings.Details{Description: "A flaw.", CVSS: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H", CVSSScore: 6.5, CVSSSource: "Red Hat"}
			if fs[i].ID == "CVE-2026-1" {
				fs[i].Details.Page = "https://access.redhat.com/security/cve/CVE-2026-1"
			}
		}
		return nil
	}
	l := lookupOf(p, nil, "images")
	if err := l.describe(p.Describe); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range l.Vulns {
		if v.Severity != "medium" || v.SeverityFrom != "Red Hat" || v.Details.CVSSScore != 6.5 || v.Details.Access != "remote, unauthenticated" {
			t.Errorf("%q: %s from %s, details %+v", v.IDs, v.Severity, v.SeverityFrom, v.Details)
		}
		got = append(got, v.Entries[0].Verdict+" | "+v.Details.Description+" | "+v.URL)
	}
	want := []string{
		VerdictUndecided + " | A flaw. | https://access.redhat.com/security/cve/CVE-2026-1",
		VerdictFixed + " |  | https://nvd.nist.gov/vuln/detail/CVE-2026-2",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("answers %q\nwant %q", got, want)
	}
}

// The page links the Fedora updates and bugs that a line of evidence names,
// and no other number.
func TestPageLinked(t *testing.T) {
	lines := []string{
		"NVD does not list the affected versions yet. No Fedora 44 update fixes it yet. Fedora bug 2598151 is open. Red Hat 10 has not fixed it.",
		"Fedora bugs 2598151, 2598152 are open",
		"Fix in testing: curl-8.18.0-18.fc44 since 2026-12-16 (FEDORA-2026-88969246c3, 2 of 3 votes)",
		"headers-more 20261023",
	}
	in, err := json.Marshal(lines)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	runNode(t, "const extLink = (url, text) => '<' + url + '|' + text + '>';"+pageScript(t, "linked")+
		"console.log(JSON.stringify("+string(in)+".map((l) => linked(l).join(''))));", &got)
	bug := func(n string) string { return "<https://bugzilla.redhat.com/show_bug.cgi?id=" + n + "|" + n + ">" }
	want := []string{
		"NVD does not list the affected versions yet. No Fedora 44 update fixes it yet. Fedora bug " + bug("2598151") + " is open. Red Hat 10 has not fixed it.",
		"Fedora bugs " + bug("2598151") + ", " + bug("2598152") + " are open",
		"Fix in testing: curl-8.18.0-18.fc44 since 2026-12-16 (<https://bodhi.fedoraproject.org/updates/FEDORA-2026-88969246c3|FEDORA-2026-88969246c3>, 2 of 3 votes)",
		"headers-more 20261023",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("linked %q\nwant %q", got, want)
	}
}

// The search box looks up only vulnerability ids, so a package such as
// cross-spawn filters rows, and the command a reader copies quotes a target
// such as an image pattern.
func TestPageLookupHelpers(t *testing.T) {
	queries := []string{"CVE-2026-92389", "cve-2026-92389", "GHSA-ABCD-efgh-2345", "go-2026-6612", "cross-spawn", "CVE-2026", "curl"}
	targets := []string{".", "registry.example.com/shop/*:v1.4.2", "it's", "github.com/acme/shop@v1.4.2"}
	in, err := json.Marshal(map[string]any{"q": queries, "t": targets})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		IDs    []string `json:"ids"`
		Quoted []string `json:"quoted"`
	}
	runNode(t, pageScript(t, "SHELL_WORD", "VULN_ID", "canonicalID", "shellWord")+
		"const x = "+string(in)+";"+
		"console.log(JSON.stringify({ids: x.q.map((q) => VULN_ID.test(q) ? canonicalID(q) : ''), quoted: x.t.map(shellWord)}));", &got)
	wantIDs := []string{"CVE-2026-92389", "CVE-2026-92389", "GHSA-abcd-efgh-2345", "GO-2026-6612", "", "", ""}
	wantQuoted := []string{".", "'registry.example.com/shop/*:v1.4.2'", `'it'\''s'`, "github.com/acme/shop@v1.4.2"}
	if !reflect.DeepEqual(got.IDs, wantIDs) || !reflect.DeepEqual(got.Quoted, wantQuoted) {
		t.Errorf("ids %q quoted %q\nwant %q %q", got.IDs, got.Quoted, wantIDs, wantQuoted)
	}
}

// The page qualifies an all-clear for places with third-party RPMs as vsec
// explain does, as a warning when one was not read inside.
func TestLookupThirdParty(t *testing.T) {
	p := Page{Kinds: map[string]string{"web": "image"}, Records: []findings.Record{record("web", "qs", "CVE-2026-1")}}
	if l := lookupOf(p, nil, "images"); l.ThirdParty != "" || l.Unsure {
		t.Errorf("without third-party RPMs: %q %v", l.ThirdParty, l.Unsure)
	}
	p.ThirdParty = []ThirdPartyRPM{{Location: "web", Name: "nginx-custom", Checked: []string{"nginx 1.31.9"}}}
	if l := lookupOf(p, nil, "images"); l.ThirdParty != "only the software vsec found inside the third-party RPM nginx-custom in 1 image is checked" || l.Unsure {
		t.Errorf("read: %q %v", l.ThirdParty, l.Unsure)
	}
	p.ThirdParty[0].Unread = "saved before"
	if l := lookupOf(p, nil, "images"); !l.Unsure {
		t.Errorf("not read: %q %v, want a warning", l.ThirdParty, l.Unsure)
	}
}
