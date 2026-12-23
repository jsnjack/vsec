package fedora

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/messages"
)

// fakeUpstream answers Unfixed's questions from maps, as engine.DB does
// from Grype's database.
type fakeUpstream struct {
	cpes      map[string][]findings.Record
	redHat    map[string][]findings.Record
	published map[string]time.Time
	asked     []string // the ids CPERecords was asked for, in order
}

func (f *fakeUpstream) CPERecords(ids []string) (map[string][]findings.Record, error) {
	f.asked = append(f.asked, ids...)
	out := map[string][]findings.Record{}
	for _, id := range ids {
		if rs, ok := f.cpes[id]; ok {
			out[id] = rs
		}
	}
	return out, nil
}

func (f *fakeUpstream) RedHatRecords(names []string) (map[string][]findings.Record, error) {
	out := map[string][]findings.Record{}
	for _, n := range names {
		if rs, ok := f.redHat[n]; ok {
			out[n] = rs
		}
	}
	return out, nil
}

func (f *fakeUpstream) Published(ids []string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	for _, id := range ids {
		if t, ok := f.published[id]; ok {
			out[id] = t
		}
	}
	return out, nil
}

func nvd(id, product, rng, fixed string) findings.Record {
	r := findings.Record{Source: "NVD", Range: rng, FixedIn: fixed}
	r.ID, r.Package, r.Ecosystem = id, product, "cpe"
	if fixed != "" {
		r.FixState = findings.FixAvailable
	}
	return r
}

func redHat(id, fixed string) findings.Record {
	r := findings.Record{Source: "Red Hat 10", FixedIn: fixed, FixState: findings.FixNone}
	r.ID, r.Package, r.Ecosystem = id, "openssl", inventory.RPM
	if fixed != "" {
		r.FixState = findings.FixAvailable
	}
	return r
}

// Unfixed finds the CVEs that someone ties to an RPM's source package and
// that no Fedora update for the release fixes, when the installed upstream
// version is in NVD's range for the products Fedora's fixes name.
func TestUnfixed(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	db := st.DataDB()
	one := 1
	updates := map[int][]bodhiUpdate{
		44: {storedUpdate("FEDORA-44-1", "security", "high", "2026-03-01 01:00:00", "",
			[]bodhiBuild{rpmBuild("openssl-3.5.9-1.fc44", 1)}, secBug("CVE-2026-10002 openssl: named for 44"))},
		45: {storedUpdate("FEDORA-45-1", "security", "high", "2026-11-01 01:00:00", "",
			[]bodhiBuild{rpmBuild("openssl-3.5.9-1.fc45", 1)}, secBug("CVE-2026-10003 openssl: the same build"))},
		46: {storedUpdate("FEDORA-46-1", "security", "high", "2026-11-02 01:00:00", "",
			[]bodhiBuild{rpmBuild("openssl-4.0.4-1.fc46", 1)}, secBug("CVE-2026-10001 openssl: fixed upstream"))},
	}
	for release, us := range updates {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := storeUpdates(ctx, tx, release, us); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	for _, tr := range []tracker{
		{Bug: 100, Component: "openssl", CVE: "CVE-2026-10004", Scope: "all"},
		{Bug: 101, Component: "openssl", CVE: "CVE-2026-10005", Scope: "43"},
		{Bug: 102, Component: "openssl", CVE: "CVE-2026-10009", Scope: "44"},
		{Bug: 103, Component: "openssl", CVE: "CVE-2026-10010", Scope: "all"},
	} {
		if _, err := db.Exec(`INSERT INTO fedora_trackers(bug, component, cve, scope) VALUES (?, ?, ?, ?)`, tr.Bug, tr.Component, tr.CVE, tr.Scope); err != nil {
			t.Fatal(err)
		}
	}
	affected := ">= 3.5.0, < 3.5.10"
	up := &fakeUpstream{
		cpes: map[string][]findings.Record{
			"CVE-2026-10001": {nvd("CVE-2026-10001", "openssl openssl", affected, "3.5.10"), nvd("CVE-2026-10001", "netapp ontap", "< 9.0", "")},
			"CVE-2026-10002": {nvd("CVE-2026-10002", "openssl openssl", affected, "3.5.10")},
			"CVE-2026-10003": {nvd("CVE-2026-10003", "openssl openssl", affected, "3.5.10")},
			"CVE-2026-10004": {nvd("CVE-2026-10004", "openssl openssl", ">= 3.0.0, < 3.0.20 || >= 3.5.0, < 3.5.12", "")},
			"CVE-2026-10006": {nvd("CVE-2026-10006", "openssl openssl", "< 3.5.5", "3.5.5")},
			"CVE-2023-10008": {nvd("CVE-2023-10008", "openssl openssl", "< 3.6.0", "3.6.0")},
			"CVE-2026-10009": {nvd("CVE-2026-10009", "openssl openssl", affected, "3.5.10")},
			"CVE-2026-10010": {nvd("CVE-2026-10010", "golang go", "< 1.30.0", "1.30.0")},
		},
		redHat: map[string][]findings.Record{"openssl": {
			redHat("CVE-2026-10006", "1:3.5.5-1.el10"), redHat("CVE-2026-10007", ""), redHat("CVE-2023-10008", "1:3.0.7-1.el10"),
		}},
		published: map[string]time.Time{"CVE-2023-10008": time.Date(2023, 5, 1, 0, 0, 0, 0, time.UTC), "CVE-2026-10006": time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
	}
	pkgs := []inventory.Package{
		pkg("openssl-libs", "3.5.9-1.fc44", "openssl-3.5.9-1.fc44.src.rpm", &one),
		pkg("openssl-devel", "3.5.9-1.fc44", "openssl-3.5.9-1.fc44.src.rpm", &one),
	}
	changelogs := map[string][]string{"openssl-libs": {"CVE-2026-10009"}}
	got, err := NewMatcher(st).Unfixed(ctx, 44, pkgs, "web", changelogs, up)
	if err != nil {
		t.Fatal(err)
	}

	var open []string
	for _, f := range got.Findings {
		open = append(open, strings.Join([]string{f.Package, f.Version, f.ID, f.FixedUpstream, f.NoDistroFix}, " | "))
		if f.FixState != findings.FixNone || !f.Open() || f.Data != findings.DataFedora || f.SourcePackage != "openssl" || f.Location != "web" {
			t.Errorf("finding %+v", f)
		}
	}
	sort.Strings(open)
	wantOpen := []string{
		"openssl-devel | 1:3.5.9-1.fc44 | CVE-2026-10001 | 3.5.10 | Fedora 46 fixed it in openssl-4.0.4-1.fc46",
		"openssl-devel | 1:3.5.9-1.fc44 | CVE-2026-10004 |  | Fedora bug 100 is open",
		"openssl-libs | 1:3.5.9-1.fc44 | CVE-2026-10001 | 3.5.10 | Fedora 46 fixed it in openssl-4.0.4-1.fc46",
		"openssl-libs | 1:3.5.9-1.fc44 | CVE-2026-10004 |  | Fedora bug 100 is open",
	}
	if !slices.Equal(open, wantOpen) {
		t.Errorf("findings\n%s\nwant\n%s", strings.Join(open, "\n"), strings.Join(wantOpen, "\n"))
	}

	// The records say why for each id someone names: open, out of range or
	// undecided; ids that Fedora's data decides have none.
	verdicts := map[string]string{}
	for _, r := range got.Records {
		v := "out of range"
		switch {
		case r.Affected:
			v = "affected"
		case r.Undecided:
			v = "undecided"
		}
		if prev, ok := verdicts[r.ID]; ok && prev != v {
			t.Errorf("%s: records disagree: %s, %s", r.ID, prev, v)
		}
		verdicts[r.ID] = v
		if r.Source != "Fedora 44 updates" {
			t.Errorf("%s: source %q", r.ID, r.Source)
		}
	}
	want := map[string]string{
		"CVE-2026-10001": "affected",
		"CVE-2026-10004": "affected",
		"CVE-2026-10006": "out of range", // only Red Hat names it, NVD's range leaves out 3.5.9
		"CVE-2026-10007": "undecided",    // NVD gives no range
		"CVE-2023-10008": "undecided",    // only Red Hat names it, and it is older than the stored updates
		"CVE-2026-10010": "undecided",    // NVD's range is of another product
	}
	if len(verdicts) != len(want) {
		t.Errorf("records for %v, want %v", verdicts, want)
	}
	for id, v := range want {
		if verdicts[id] != v {
			t.Errorf("%s: %s, want %s", id, verdicts[id], v)
		}
	}
	for _, r := range got.Records {
		if r.ID == "CVE-2023-10008" && !strings.Contains(r.Note, "NVD published it on 2023-05-01, but vsec has Fedora updates only from 2026-03-01") {
			t.Errorf("CVE-2023-10008 note %q", r.Note)
		}
	}
	messages.Golden(t, "Fedora vulnerabilities with no fix yet", notesOf(got.Records))
}

// notesOf returns the notes of records, once each.
func notesOf(records []findings.Record) []string {
	var out []string
	for _, r := range records {
		if !slices.Contains(out, r.Note) {
			out = append(out, r.Note)
		}
	}
	return out
}

func TestInConstraint(t *testing.T) {
	cases := []struct {
		version, constraint string
		in, ok              bool
	}{
		{"3.5.9", ">= 3.5.0, < 3.5.10", true, true},
		{"3.5.10", ">= 3.5.0, < 3.5.10", false, true},
		{"4.0.3", ">= 3.5.0, < 3.5.10 || >= 4.0.0, < 4.0.4", true, true},
		{"1.14", "<= 1.14", true, true},
		{"2.1.0", "= 2.1.0", true, true},
		{"2.1.0", "== 2.1.1", false, true},
		{"0.9~rc2", "< 0.9", true, true},
		{"0.9~rc2", "< 0.9-rc1", false, true}, // NVD's pre-release sorts before the release, as RPM's tilde does
		{"0.9~rc2", "< 0.9-rc4", true, true},
		{"1.9.17p2", "< 1.9.17p1", false, true},
		{"1.0", "", false, false},
		{"1.0", "~> 1.0", false, false},
	}
	for _, c := range cases {
		if in, ok := inConstraint(c.version, c.constraint); in != c.in || ok != c.ok {
			t.Errorf("inConstraint(%q, %q) = %v, %v, want %v, %v", c.version, c.constraint, in, ok, c.in, c.ok)
		}
	}
}

func TestSameName(t *testing.T) {
	cases := []struct {
		product, name string
		want          bool
	}{
		{"openssl openssl", "openssl", true},
		{"libexpat_project libexpat", "expat", true},
		{"nodejs node.js", "nodejs22", true},
		{"python python", "python3.14", true},
		{"postgresql postgresql", "postgresql18", true},
		{"postgresql postgresql", "libpq", true},
		{"x.org x_server", "xorg-x11-server", true},
		{"x.org xwayland", "xorg-x11-server", false},
		{"golang go", "skopeo", false},
		{"isaacs tar", "tar", true}, // why products come from Fedora's own fixes first
		{"oracle java", "libxslt", false},
	}
	for _, c := range cases {
		if got := sameName(c.product, c.name); got != c.want {
			t.Errorf("sameName(%q, %q) = %v, want %v", c.product, c.name, got, c.want)
		}
	}
}

func TestUpstreamVersion(t *testing.T) {
	cases := map[EVR]string{
		{Version: "1.9.17", Release: "10.p2.fc44"}: "1.9.17p2",
		{Version: "1.9.17", Release: "10.fc44"}:    "1.9.17",
		{Version: "3.5.9", Release: "1.fc44"}:      "3.5.9",
	}
	for e, want := range cases {
		if got := upstreamVersion(e); got != want {
			t.Errorf("upstreamVersion(%v) = %q, want %q", e, got, want)
		}
	}
}

func TestFixedInBuild(t *testing.T) {
	installed := EVR{Epoch: 1, Version: "3.5.9", Release: "2.fc44"}
	cases := []struct {
		name string
		fix  otherFix
		want bool
	}{
		{"the same build in another release", otherFix{Release: 45, EVR: EVR{Version: "3.5.9", Release: "2.fc45"}}, true},
		{"an older build in another release", otherFix{Release: 45, EVR: EVR{Version: "3.5.9", Release: "1.fc45"}}, true},
		{"a later build", otherFix{Release: 45, EVR: EVR{Version: "3.5.9", Release: "3.fc45"}}, false},
		{"another version", otherFix{Release: 46, EVR: EVR{Version: "4.0.4", Release: "1.fc46"}}, false},
		{"the release itself", otherFix{Release: 44, EVR: EVR{Version: "3.5.9", Release: "1.fc44"}}, false},
	}
	for _, c := range cases {
		if got := fixedInBuild([]otherFix{c.fix}, 44, installed); got != c.want {
			t.Errorf("%s: fixedInBuild = %v, want %v", c.name, got, c.want)
		}
	}
}
