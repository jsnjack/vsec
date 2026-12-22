package report

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

// The JSON is the fix plan: one line per change and per package with no fix
// yet, each vulnerability once wherever and in whatever version it was found,
// and whether the scan was complete.
// A base image that could not be read is no failure, but the plan is not
// complete without it.
func TestJSONIncomplete(t *testing.T) {
	var b strings.Builder
	if err := JSON(&b, Header{Title: "shop", UnreadBases: []string{"registry.example.com/shop/base:2"}, Warnings: []string{"base image could not be read"}}, nil); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); !strings.Contains(s, `"complete": false`) || !strings.Contains(s, `"failures": []`) {
		t.Errorf("JSON = %s, want an incomplete plan without failures", s)
	}
}

func TestJSON(t *testing.T) {
	glob := func(location, id string, aliases ...string) findings.Finding {
		return findings.Finding{Location: location, Ecosystem: "npm", Package: "glob", Version: "13.0.6", ID: id, Aliases: aliases, Severity: findings.High, Shipped: true,
			FixedIn: "14.0.6", FixState: findings.FixAvailable, EPSS: 0.0123456, Paths: []string{"/app/package-lock.json"}}
	}
	soup := findings.Finding{Location: "web", Ecosystem: "python", Package: "soupsieve", Version: "2.10", ID: "CVE-2026-3", Severity: findings.Critical, KEV: true, Shipped: true,
		FixedIn: "2.11", FixState: findings.FixAvailable, Paths: []string{"/venv/soupsieve-2.10.dist-info/METADATA", "/venv/soupsieve-2.10.dist-info/RECORD", "/venv/soupsieve-2.10.dist-info/top_level.txt"}}
	curl := findings.Finding{Location: "web", Ecosystem: "rpm", Package: "curl", Version: "8.18.0-1.fc44", ID: "CVE-2026-4", Severity: findings.Medium, Shipped: true,
		FixedIn: "8.18.0-2.fc44", FixState: findings.FixAvailable, Advisory: "FEDORA-2026-a", Paths: []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite"}}
	glibc := findings.Finding{Location: "web", Ecosystem: "rpm", Package: "glibc", Version: "2.43-9.fc44", ID: "CVE-2026-5", Severity: findings.Low, Shipped: true,
		FixState: findings.FixNone, NoDistroFix: "nvd", FixedUpstream: "2.45"}
	tests := findings.Finding{Location: "web", Ecosystem: "npm", Package: "jest\x1b[2J", Version: "29.0.0", ID: "GHSA-t", Severity: findings.High, FixedIn: "29.1.0", FixState: findings.FixAvailable}
	older := glob("web", "CVE-2026-1", "GHSA-b")
	older.Version = "12.0.0"
	list := []findings.Finding{older, glob("web", "CVE-2026-1", "GHSA-a"), glob("api", "CVE-2026-1", "GHSA-a"), soup, curl, glibc, tests}
	h := Header{Title: "shop <v1>", DataAsOf: time.Date(2026, 12, 8, 12, 40, 0, 0, time.UTC), Failures: []string{"image api: 401 unauthorized"}}

	var b strings.Builder
	if err := JSON(&b, h, list); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Target   string        `json:"target"`
		Complete bool          `json:"complete"`
		DataAsOf string        `json:"data_as_of"`
		Counts   jsonCounts    `json:"counts"`
		Fix      []jsonChange  `json:"fix"`
		NoFixYet []jsonWaiting `json:"no_fix_yet"`
		Warnings []string      `json:"warnings"`
		Failures []string      `json:"failures"`
	}
	if err := json.Unmarshal([]byte(b.String()), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, b.String())
	}
	if got.Target != "shop <v1>" || got.Complete || got.DataAsOf != "2026-12-08T12:40:00Z" || got.Warnings == nil || !reflect.DeepEqual(got.Failures, h.Failures) {
		t.Errorf("header: %+v", got)
	}
	if c := Count(list); got.Counts != (jsonCounts{c.Fixable, c.Changes, c.NoFixYet, c.Open}) || got.Counts != (jsonCounts{4, 3, 1, 5}) {
		t.Errorf("counts %+v, Count says %+v; want 4 fixable by 3 changes, 1 no fix yet, 5 open", got.Counts, c)
	}
	want := []jsonChange{
		{Change: "soupsieve 2.10 → 2.11", Ecosystem: "python", Package: "soupsieve", From: []string{"2.10"}, To: "2.11", Step: routeMinor,
			FoundIn: []jsonPlace{{"web", []string{"/venv/soupsieve-2.10.dist-info/METADATA"}}}, Fixes: []jsonVulnerability{{ID: "CVE-2026-3", Severity: "critical", KEV: true}}},
		{Change: "glob 12.0.0, 13.0.6 → 14.0.6", Ecosystem: "npm", Package: "glob", From: []string{"12.0.0", "13.0.6"}, To: "14.0.6", Step: routeMajor,
			FoundIn: []jsonPlace{{"api", []string{"/app/package-lock.json"}}, {"web", []string{"/app/package-lock.json"}}},
			Fixes:   []jsonVulnerability{{ID: "CVE-2026-1", OtherIDs: []string{"GHSA-a", "GHSA-b"}, Severity: "high", EPSS: 0.01235}}},
		{Change: "Rebuild with the distribution's updates: curl", Packages: []string{"curl"}, Step: routeRebuild,
			FoundIn: []jsonPlace{{Location: "web"}}, Fixes: []jsonVulnerability{{ID: "CVE-2026-4", Severity: "medium"}}},
	}
	if !reflect.DeepEqual(got.Fix, want) {
		t.Errorf("fix\n%+v\nwant\n%+v", got.Fix, want)
	}
	if w := []jsonWaiting{{Package: "glibc", Version: "2.43-9.fc44", Ecosystem: "rpm", WaitsFor: "a Fedora update, fixed upstream in 2.45", Severity: "low", Vulnerabilities: []string{"CVE-2026-5"}}}; !reflect.DeepEqual(got.NoFixYet, w) {
		t.Errorf("no_fix_yet %+v, want %+v", got.NoFixYet, w)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(line, `{"`) && !json.Valid([]byte(strings.TrimSuffix(line, ","))) {
			t.Errorf("a change or package is not whole on its line: %s", line)
		}
	}

	// Nothing found is an empty plan, not null lists.
	b.Reset()
	if err := JSON(&b, Header{Title: "shop"}, nil); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); !json.Valid([]byte(s)) || !strings.Contains(s, "\"complete\": true") || !strings.Contains(s, "\"fix\": [],\n\"no_fix_yet\": [],\n\"warnings\": [],\n\"failures\": []\n}") {
		t.Errorf("empty plan:\n%s", s)
	}
}
