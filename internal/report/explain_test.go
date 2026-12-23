package report

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/messages"
)

// keepIDs keeps what names any of ids, as scan.Known.Keep does.
func keepIDs(ids ...string) func([]string) bool {
	return func(of []string) bool {
		return slices.ContainsFunc(of, func(id string) bool { return slices.Contains(ids, id) })
	}
}

func curl(location string) findings.Finding {
	return findings.Finding{Location: location, Ecosystem: "rpm", Package: "curl", Version: "8.18.0-17.fc44", SourcePackage: "curl", ID: "CVE-2026-9"}
}

func fedoraRecord(location string, affected bool) findings.Record {
	f := curl(location)
	f.Data, f.FixedIn, f.Advisory = findings.DataFedora, "8.18.0-16.fc44", "FEDORA-2026-a1"
	return findings.Record{Finding: f, Source: "Fedora 44 updates", Range: "< 8.18.0-16.fc44", Affected: affected}
}

func grypeFedoraRecord(location string, affected bool) findings.Record {
	f := curl(location)
	f.Data = findings.DataAdvisory
	return findings.Record{Finding: f, Source: "Fedora 44", Range: "< 0:8.18.0-16.fc44", Affected: affected}
}

// Explain gives each package version one verdict, from its finding when
// the scan reported one, otherwise from the records that decide it.
func TestExplainVerdicts(t *testing.T) {
	open := curl("web")
	open.Shipped, open.Severity, open.FixedIn, open.FixState = true, findings.High, "8.18.0-18.fc44", findings.FixAvailable
	notShipped := findings.Finding{Location: "web", Ecosystem: "npm", Package: "jest", Version: "29.0.0", ID: "CVE-2026-9"}
	notPresent := findings.Finding{Location: "web", Ecosystem: "go-module", Package: "golang.org/x/net", Version: "v0.59.0", ID: "GO-2026-9", Aliases: []string{"CVE-2026-9"}, Shipped: true, Reachability: findings.ReachNotPresent}
	other := findings.Finding{Location: "web", Ecosystem: "npm", Package: "qs", Version: "6.0.0", ID: "CVE-2026-1", Shipped: true}
	vendored := findings.Finding{Location: "web", Ecosystem: "binary", Package: "zlib", Version: "1.2.11", ID: "CVE-2026-9"}
	noFedoraFix := curl("web")
	noFedoraFix.Shipped, noFedoraFix.FixState, noFedoraFix.Data = true, findings.FixNone, findings.DataFedora
	noFedoraFix.NoDistroFix, noFedoraFix.FixedUpstream = "Fedora bug 1 is open", "8.19.0"
	cases := []struct {
		name    string
		list    []findings.Finding
		records []findings.Record
		aside   []findings.SetAside
		verdict string
		why     []string
		checks  int
	}{
		{"open finding", []findings.Finding{open}, []findings.Record{fedoraRecord("web", true)}, nil, VerdictOpen, []string{"fixed in 8.18.0-18.fc44"}, 1},
		{"not shipped", []findings.Finding{notShipped}, nil, nil, VerdictNotShipped, []string{"not shipped: only tests or development use the package"}, 0},
		{"Go code not present", []findings.Finding{notPresent}, nil, nil, VerdictNotAffected, []string{"not affected: govulncheck found the vulnerable code not used"}, 0},
		{"version outside the range", nil, []findings.Record{fedoraRecord("web", false)}, nil, VerdictFixed, nil, 1},
		// vsec's own Fedora data decides; Grype's copy only cross-checks,
		// even when it disagrees.
		{"Fedora data decides over Grype's copy", nil, []findings.Record{grypeFedoraRecord("web", true), fedoraRecord("web", false)}, nil, VerdictFixed, nil, 1},
		{"in range, set aside by a rule", nil, []findings.Record{grypeFedoraRecord("web", true)}, []findings.SetAside{{Finding: curl("web"), Reason: findings.AsideGrypeFedora}},
			VerdictSetAside, []string{findings.AsideGrypeFedora}, 1},
		{"in range, reported by no matcher", nil, []findings.Record{grypeFedoraRecord("web", true)}, nil, VerdictSetAside, []string{"listed as affected, but the scan did not report it"}, 1},
		{"set aside without a record", nil, nil, []findings.SetAside{{Finding: vendored, Reason: "Grype excluded it: a rule"}}, VerdictSetAside, []string{"Grype excluded it: a rule"}, 0},
		// Fedora's data names fixes only; when no data gives versions, vsec
		// cannot tell, and says so rather than outside the range.
		{"no Fedora fix and no versions", nil, []findings.Record{{Finding: curl("web"), Source: "Fedora 44 updates", Undecided: true, Note: "NVD does not list the affected versions yet. No Fedora 44 update fixes it yet. Red Hat 10 lists it."}}, nil, VerdictUndecided, nil, 1},
		{"no Fedora fix, in NVD's range", []findings.Finding{noFedoraFix}, []findings.Record{{Finding: noFedoraFix, Source: "Fedora 44 updates", Range: "< 8.19.0", Affected: true}}, nil, VerdictOpen, []string{"no Fedora fix yet, fixed upstream in 8.19.0"}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			list := append(slices.Clone(c.list), other)
			answers, clear := Explain(keepIDs("CVE-2026-9", "GO-2026-9"), []string{"api", "web"}, list, c.records, c.aside)
			if len(answers) != 1 {
				t.Fatalf("answers %+v, want one", answers)
			}
			a := answers[0]
			if a.Location != "web" || a.Verdict != c.verdict || !reflect.DeepEqual(a.Why, c.why) || a.Checks != c.checks {
				t.Errorf("answer %s %q why %q checks %d, want web %q why %q checks %d", a.Location, a.Verdict, a.Why, a.Checks, c.verdict, c.why, c.checks)
			}
			if c.checks > 0 && a.Records[0].Data == findings.DataAdvisory && len(a.Records) > 1 {
				t.Errorf("records %+v: vsec's Fedora data must come first", a.Records)
			}
			if !reflect.DeepEqual(clear, []string{"api"}) {
				t.Errorf("clear %q, want the place no record names", clear)
			}
		})
	}
}

// A place's verdict is that of its worst package, and the result line says
// whether the vulnerability affects any place, or why vsec cannot tell.
func TestExplainResult(t *testing.T) {
	data := time.Date(2026, 12, 14, 11, 19, 0, 0, time.UTC)
	fixed := Answer{Location: "web", Package: "curl", Verdict: VerdictFixed}
	cases := []struct {
		name string
		e    Explanation
		mark display.Mark
		want string
	}{
		{"open somewhere", Explanation{Found: true, Answers: []Answer{fixed, {Location: "web", Package: "libcurl", Verdict: VerdictOpen}, {Location: "api", Verdict: VerdictFixed}}, Clear: []string{"db"}},
			display.Warning, "CVE-2026-9 is open in 1 image of 3"},
		{"set aside", Explanation{Found: true, Answers: []Answer{{Location: "web", Verdict: VerdictSetAside}}},
			display.Warning, "CVE-2026-9 is listed for a version in 1 image, but vsec excluded it; see why above"},
		{"cannot tell", Explanation{Found: true, Answers: []Answer{fixed, {Location: "web", Package: "gzip", Verdict: VerdictUndecided}, {Location: "api", Verdict: VerdictFixed}}},
			display.Warning, "CVE-2026-9 may affect 1 image of 2, but there is not enough data to confirm it; see why above"},
		{"unknown id", Explanation{Clear: []string{"web"}},
			display.Warning, "CVE-2026-9 is not in the vulnerability data of 2026-12-14 11:19 UTC. It may be newer than the data, or mistyped."},
		{"known without packages", Explanation{Found: true, Status: findings.StatusAnalyzing, Clear: []string{"web"}},
			display.Warning, "CVE-2026-9 is known, but the data does not list the affected packages yet (NVD is still analysing it)"},
		{"affects none", Explanation{Found: true, Answers: []Answer{fixed, {Location: "api", Verdict: VerdictNotShipped}}, Clear: []string{"db"}, Named: []findings.Record{{}}},
			display.OK, "CVE-2026-9 affects none of 3 images: 1 ships a version outside the affected range, 1 contains it only as not affected, not shipped or not used, 1 does not contain an affected package"},
		{"affects none, with a third-party RPM read inside", Explanation{Found: true, Answers: []Answer{fixed}, Named: []findings.Record{{}},
			ThirdParty: []ThirdPartyRPM{{Location: "web", Name: "nginx-custom", Checked: []string{"nginx 1.31.9"}}}},
			display.OK, "CVE-2026-9 affects none of 1 image: 1 ships a version outside the affected range; only the software vsec found inside the third-party RPM nginx-custom in 1 image is checked"},
		{"affects none, with a third-party RPM not read inside", Explanation{Found: true, Answers: []Answer{fixed}, Named: []findings.Record{{}},
			ThirdParty: []ThirdPartyRPM{{Location: "web", Name: "nginx-custom", Unread: "saved before"}, {Location: "api", Name: "tool"}}},
			display.Warning, "CVE-2026-9 affects none of 1 image: 1 ships a version outside the affected range; but the third-party RPMs nginx-custom, tool in 2 images may hold software vsec did not find or read"},
		{"affects none, with many third-party RPMs", Explanation{Found: true, Answers: []Answer{fixed}, Named: []findings.Record{{}},
			ThirdParty: []ThirdPartyRPM{{Location: "web", Name: "a"}, {Location: "web", Name: "b"}, {Location: "web", Name: "c"}, {Location: "web", Name: "d"}, {Location: "web", Name: "e"}, {Location: "web", Name: "f"}}},
			display.Warning, "CVE-2026-9 affects none of 1 image: 1 ships a version outside the affected range; but the third-party RPMs a, b, c, d and 2 others in 1 image may hold software vsec did not find or read"},
	}
	var texts []string
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.e.ID, c.e.Data, c.e.Header.Unit = "CVE-2026-9", data, "images"
			mark, text := ExplainResult(c.e)
			texts = append(texts, string(mark)+" "+text)
			if mark != c.mark || text != c.want {
				t.Errorf("result %v %q\nwant %v %q", mark, text, c.mark, c.want)
			}
		})
	}
	messages.Golden(t, "vsec explain: the result line", texts)
}

// The TSV has one row per package version and place, and one per place no
// record names, with the record that decided.
func TestExplainTSV(t *testing.T) {
	answers, clear := Explain(keepIDs("CVE-2026-9"), []string{"api", "web"}, nil,
		[]findings.Record{grypeFedoraRecord("web", false), fedoraRecord("web", false)}, nil)
	var b bytes.Buffer
	err := ExplainTSV(&b, Explanation{ID: "CVE-2026-9", Answers: answers, Clear: clear})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join(ExplainTSVHeader, "\t") + "\n" +
		"CVE-2026-9\tweb\tfixed\trpm\tcurl\t8.18.0-17.fc44\t\tFedora 44 updates\t< 8.18.0-16.fc44\t8.18.0-16.fc44\tFEDORA-2026-a1\thttps://nvd.nist.gov/vuln/detail/CVE-2026-9\n" +
		"CVE-2026-9\tapi\tnot named\t\t\t\t\t\t\t\t\thttps://nvd.nist.gov/vuln/detail/CVE-2026-9\n"
	if b.String() != want {
		t.Errorf("TSV:\n%s\nwant:\n%s", b.String(), want)
	}
}

// The text groups the binary packages of one source package with the same
// evidence across places, and says where Grype's copy of Fedora's data
// agrees.
func TestExplainTerminal(t *testing.T) {
	var records []findings.Record
	for _, place := range []string{"api", "web"} {
		for _, pkg := range []string{"curl", "libcurl"} {
			own, grype := fedoraRecord(place, false), grypeFedoraRecord(place, false)
			own.Package, grype.Package = pkg, pkg
			records = append(records, own, grype)
		}
	}
	answers, clear := Explain(keepIDs("CVE-2026-9"), []string{"api", "db", "web"}, nil, records, nil)
	e := Explanation{ID: "CVE-2026-9", IDs: []string{"CVE-2026-9", "GHSA-xxxx-yyyy-zzzz", "ALSA-2026:1", "DSA-1"}, Found: true, Severity: findings.High, RatedBy: "NVD",
		Details: findings.Details{Description: "A bug. More text."}, Header: Header{Title: "shop:v1", Unit: "images"}, Answers: answers, Clear: clear}
	var b bytes.Buffer
	if err := ExplainTerminal(&b, false, 0, e); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"CVE-2026-9 · High (NVD) · A bug.",
		"also GHSA-xxxx-yyyy-zzzz and 2 advisories of distributions and image vendors",
		"Outside the affected range · 2 images",
		"curl, libcurl 8.18.0-17.fc44",
		"Fedora 44 updates: affected < 8.18.0-16.fc44 · fixed in 8.18.0-16.fc44 · FEDORA-2026-a1",
		"Grype's copy of Fedora 44's data agrees",
		"in api, web",
		"Affected package not present · 1 image",
		"✓ CVE-2026-9 affects none of 3 images",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text has no %q:\n%s", want, b.String())
		}
	}
}

// What the data names lists NVD's CPE ranges and the language packages
// first, as customers' scanners compare upstream versions, then the
// packages most sources name, up to maxNamed.
func TestNamedLines(t *testing.T) {
	named := []findings.Record{
		{Finding: findings.Finding{Ecosystem: "rpm", Package: "curl"}, Source: "Fedora 44"},
		{Finding: findings.Finding{Ecosystem: "rpm", Package: "curl"}, Source: "Fedora 45"},
		{Finding: findings.Finding{Ecosystem: "deb", Package: "curl"}, Source: "Debian 12"},
		{Finding: findings.Finding{Ecosystem: "apk", Package: "curl-dev"}, Source: "Alpine 3"},
		{Finding: findings.Finding{Ecosystem: "python", Package: "pycurl"}, Source: "GitHub", Range: "<7.45"},
		{Finding: findings.Finding{Ecosystem: "cpe", Package: "haxx curl"}, Source: "NVD", Range: ">= 8.17.0, < 8.20.2"},
		{Finding: findings.Finding{Ecosystem: "cpe", Package: "haxx curl"}, Source: "NVD", Range: ">= 7.15.0, < 8.14.3"},
	}
	for i := range 12 {
		named = append(named, findings.Record{Finding: findings.Finding{Ecosystem: "apk", Package: "pkg" + string(rune('a'+i))}, Source: "Wolfi"})
	}
	got := namedLines(named)
	want := [][2]string{
		{"haxx curl (CPE)", "NVD: >= 8.17.0, < 8.20.2 || >= 7.15.0, < 8.14.3"},
		{"pycurl", "GitHub: <7.45"},
		{"curl", "Debian 12, Fedora 44, 45"},
	}
	if len(got) != maxNamed+1 || !reflect.DeepEqual(got[:3], want) || got[maxNamed] != [2]string{"", "and 6 other packages"} {
		t.Errorf("named lines %q", got)
	}
}
