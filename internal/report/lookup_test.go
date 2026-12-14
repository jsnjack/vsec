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
	packed, err := packedLookup(p, list)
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
	if packed, err := packedLookup(Page{Kinds: p.Kinds}, list); packed != "" || err != nil {
		t.Errorf("a scan without evidence packs %q, %v", packed, err)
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
