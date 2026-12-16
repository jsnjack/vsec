package report

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// The fix plan groups fixable vulnerabilities by the change that fixes them
// and the others by the package that waits for a fix, each ordered by known
// exploited, then severity, then how many it fixes.
func TestPlan(t *testing.T) {
	open := func(f findings.Finding) findings.Finding {
		f.Shipped = true
		if f.Severity == findings.Unknown {
			f.Severity = findings.Medium
		}
		return f
	}
	fix := findings.FixAvailable
	list := []findings.Finding{
		// One Go toolchain change for two binaries on different versions.
		open(findings.Finding{Location: "api", Ecosystem: "go-stdlib", Package: "stdlib", Version: "go1.27.1", ID: "GO-1", FixedIn: "1.27.4", FixState: fix}),
		open(findings.Finding{Location: "web", Ecosystem: "go-stdlib", Package: "stdlib", Version: "go1.27.3", ID: "GO-2", FixedIn: "1.27.5", FixState: fix}),
		// The target is the version that fixes both; a major step wins.
		open(findings.Finding{Location: "web", Ecosystem: "npm", Package: "glob", Version: "13.0.6", ID: "GHSA-a", Severity: findings.High, FixedIn: "13.0.7", FixState: fix}),
		open(findings.Finding{Location: "web", Ecosystem: "npm", Package: "glob", Version: "13.0.6", ID: "GHSA-b", FixedIn: "14.0.6", FixState: fix}),
		// Distribution updates are one rebuild.
		open(findings.Finding{Location: "web", Ecosystem: "rpm", Package: "curl", Version: "8.18.0-1.fc44", ID: "CVE-2026-1", FixedIn: "8.18.0-2.fc44", FixState: fix, Advisory: "FEDORA-2026-a"}),
		open(findings.Finding{Location: "web", Ecosystem: "rpm", Package: "openssl-libs", Version: "1:3.5.9-1.fc44", ID: "CVE-2026-2", FixedIn: "1:3.5.10-1.fc44", FixState: fix, Advisory: "FEDORA-2026-b"}),
		// Software in a third-party RPM is fixed by rebuilding that RPM.
		open(findings.Finding{Location: "web", Ecosystem: "binary", Package: "nginx", Version: "1.31.9", ID: "CVE-2026-3", KEV: true, FixedIn: "1.31.10", FixState: fix, RPM: "nginx-custom", ThirdPartyRPM: true}),
		// No fix the product can take yet.
		open(findings.Finding{Location: "web", Ecosystem: "npm", Package: "tar", Version: "7.5.22", ID: "GHSA-c", Severity: findings.High, FixedIn: "7.5.24, 8.0.0", FixState: fix, RPM: "nodejs22-npm"}),
		open(findings.Finding{Location: "web", Ecosystem: "npm", Package: "tar", Version: "7.5.22", ID: "GHSA-d", Severity: findings.High, FixedIn: "8.0.2", FixState: fix, RPM: "nodejs22-npm"}),
		open(findings.Finding{Location: "web", Ecosystem: "rpm", Package: "openssl-libs", Version: "1:3.5.9-1.fc44", ID: "CVE-2026-4", Severity: findings.Critical, FixState: findings.FixNone, NoDistroFix: "nvd", FixedUpstream: "3.5.10"}),
		open(findings.Finding{Location: "web", Ecosystem: "rpm", Package: "openssl-libs", Version: "1:3.5.9-1.fc44", ID: "CVE-2026-5", Severity: findings.Critical, FixState: findings.FixNone, NoDistroFix: "nvd", FixedUpstream: "3.5.9"}),
		open(findings.Finding{Location: "web", Ecosystem: "deb", Package: "tar", Version: "1.35", ID: "CVE-2005-1", FixState: findings.FixWontFix}),
		open(findings.Finding{Location: "web", Ecosystem: "deb", Package: "tar", Version: "1.35", ID: "CVE-2005-2", FixState: findings.FixNone}),
		open(findings.Finding{Location: "web", Ecosystem: "deb", Package: "unzip", Version: "6.0", ID: "CVE-2022-1", Severity: findings.Low, FixState: findings.FixWontFix}),
		// Not counted at all.
		{Location: "web", Ecosystem: "npm", Package: "jest", Version: "29.0.0", ID: "GHSA-e", Severity: findings.Critical, FixedIn: "29.1.0", FixState: fix},
	}
	vs := vulnerabilities(list)
	p := planOf(vs, list)

	var changes, waits []string
	for i, c := range p.changes {
		changes = append(changes, fmt.Sprintf("%s | %s | %d", c.title(), c.step, len(c.rows)))
		for _, r := range c.rows {
			if p.change[r] != i || p.wait[r] >= 0 {
				t.Errorf("row %s of %q names change %d, wait %d", vs[r].id, c.title(), p.change[r], p.wait[r])
			}
		}
	}
	for i, w := range p.waiting {
		waits = append(waits, fmt.Sprintf("%s %s | %s | %d", w.pkg, w.version, w.text(), len(w.rows)))
		for _, r := range w.rows {
			if p.wait[r] != i || p.change[r] >= 0 {
				t.Errorf("row %s of %q names wait %d, change %d", vs[r].id, w.pkg, p.wait[r], p.change[r])
			}
		}
	}
	if want := []string{
		"nginx 1.31.9 → 1.31.10 in the RPM nginx-custom | patch | 1",
		"glob 13.0.6 → 14.0.6 | major | 2",
		"Build with Go 1.27.5 | patch | 2",
		"Rebuild with the distribution's updates: curl, openssl-libs | rebuild | 2",
	}; !reflect.DeepEqual(changes, want) {
		t.Errorf("changes\n%s\nwant\n%s", strings.Join(changes, "\n"), strings.Join(want, "\n"))
	}
	if want := []string{
		"openssl-libs 1:3.5.9-1.fc44 | a Fedora update, fixed upstream in 3.5.10 | 2",
		"tar 7.5.22 | an RPM update of nodejs22-npm, fixed upstream in 8.0.2 | 2",
		"tar 1.35 | a fix: none released yet · 1 won't fix | 2",
		"unzip 6.0 | nothing: the vendor will not fix them | 1",
	}; !reflect.DeepEqual(waits, want) {
		t.Errorf("waiting\n%s\nwant\n%s", strings.Join(waits, "\n"), strings.Join(want, "\n"))
	}
	for i, r := range vs {
		if r.state() != stateOpen && (p.change[i] >= 0 || p.wait[i] >= 0) {
			t.Errorf("%s is not open but in the plan", r.id)
		}
	}
	c := Count(list)
	if c.Open != 14 || c.Fixable != 7 || c.Changes != 4 || c.NoFixYet != 7 {
		t.Errorf("counts open %d, fixable %d by %d, no fix yet %d: want 14, 7 by 4, 7", c.Open, c.Fixable, c.Changes, c.NoFixYet)
	}
}

// A package that waits for a Fedora update says how many of its
// vulnerabilities one in testing fixes, and when the last of those comes.
func TestPlanInTesting(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 1, 0, 0, 0, time.UTC) }
	waits := func(pkg, id, build, upstream string, expected time.Time) findings.Finding {
		return findings.Finding{Location: "web", Shipped: true, Severity: findings.High, Ecosystem: "rpm", Package: pkg, Version: "1.0-1.fc44", ID: id,
			FixState: findings.FixNone, NoDistroFix: "Fedora bug 1 is open", FixInTesting: build, FixExpected: expected, FixedUpstream: upstream}
	}
	list := []findings.Finding{
		waits("glibc", "CVE-2026-1", "glibc-1.0-2.fc44", "", day(17)),
		waits("glibc", "CVE-2026-2", "", "1.1", time.Time{}),
		waits("glibc", "CVE-2026-3", "glibc-1.0-2.fc44", "", day(19)),
		waits("sudo", "CVE-2026-4", "sudo-1.0-2.fc44", "1.1", day(18)),
		waits("tar", "CVE-2026-5", "tar-1.0-2.fc44", "", time.Time{}),
	}
	got := map[string]string{}
	for _, w := range planOf(vulnerabilities(list), list).waiting {
		got[w.pkg] = w.text()
	}
	want := map[string]string{
		"glibc": "a Fedora update, 2 of 3 in testing, expected about 2026-12-19, fixed upstream in 1.1",
		"sudo":  "a Fedora update, in testing, expected about 2026-12-18",
		"tar":   "a Fedora update, in testing",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("waiting %q\nwant %q", got, want)
	}
	if c := Count(list); c.Fixable != 0 || c.NoFixYet != 5 {
		t.Errorf("fixable %d, no fix yet %d: want 0 and 5, as a build in testing is no fix to take yet", c.Fixable, c.NoFixYet)
	}
	if s := fixText(list[0]); s != "no Fedora fix yet, glibc-1.0-2.fc44 is in testing" {
		t.Errorf("fix text %q", s)
	}
}

// A change names the packages that need the one it upgrades, and says which
// of them do not allow the new version: every output shows those, because
// the upgrade alone fails or leaves the old copy in place.
func TestPlanNeeds(t *testing.T) {
	f := func(location, pkg, version, id, fixed string) findings.Finding {
		return findings.Finding{Location: location, Ecosystem: "python", Package: pkg, Version: version, ID: id, Severity: findings.High, Shipped: true, FixState: findings.FixAvailable, FixedIn: fixed}
	}
	list := []findings.Finding{f("web", "core-lib", "1.2.0", "CVE-2026-1", "2.4.0"), f("web", "soupsieve", "2.5", "CVE-2026-2", "4.0.0"), f("web", "tomli", "1.0", "CVE-2026-3", "2.0"),
		f("web", "core-lib", "1.2.0", "CVE-2026-4", "1.2.9")}
	needed := func(location, pkg, version string, by ...inventory.Need) Installed {
		return Installed{Location: location, Ecosystem: "python", Name: pkg, Version: version, NeededBy: by}
	}
	bs4 := inventory.Need{Name: "beautifulsoup4", Version: "4.12.3", Requires: ">=1.6.1"}
	h := Header{Title: "shop", Packages: []Installed{
		needed("web", "core-lib", "1.2.0", inventory.Need{Name: "a-theme", Version: "1.0"}, inventory.Need{Name: "app-plugin", Version: "3.1.0", Requires: "<2.0.0,>=1.2.0"}),
		needed("web", "soupsieve", "2.5", bs4, bs4),
		needed("web", "tomli", "1.0", inventory.Need{Name: "black", Version: "24", Requires: "<2", Marker: `python_version < "3.11"`}),
		// Neither another place nor another version of it counts.
		needed("api", "soupsieve", "2.5", inventory.Need{Name: "elsewhere", Version: "1", Requires: "<3"}),
		needed("web", "soupsieve", "2.9", inventory.Need{Name: "older", Version: "1", Requires: "<3"}),
	}}
	yes, no := true, false
	want := map[string][]jsonNeed{
		"core-lib":  {{Package: "app-plugin", Version: "3.1.0", Requires: "<2.0.0,>=1.2.0", AllowsFix: &no}, {Package: "a-theme", Version: "1.0"}},
		"soupsieve": {{Package: "beautifulsoup4", Version: "4.12.3", Requires: ">=1.6.1", AllowsFix: &yes}},
		"tomli":     {{Package: "black", Version: "24", Requires: "<2", Marker: `python_version < "3.11"`}},
	}
	var b strings.Builder
	if err := JSON(&b, h, list); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Fix []jsonChange `json:"fix"`
	}
	if err := json.Unmarshal([]byte(b.String()), &got); err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Fix {
		if !reflect.DeepEqual(c.NeededBy, want[c.Package]) {
			t.Errorf("%s is needed by %+v, want %+v", c.Package, c.NeededBy, want[c.Package])
		}
	}

	const held = "held back by app-plugin 3.1.0, which needs "
	b.Reset()
	if err := Terminal(&b, false, 200, h, list); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); !strings.Contains(s, "\n      "+held+"<2.0.0,>=1.2.0\n") || strings.Count(s, "held back") != 1 {
		t.Errorf("terminal: want only core-lib held back:\n%s", s)
	}
	b.Reset()
	if err := Markdown(&b, h, list); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); strings.Count(s, "<br>"+held) != 1 {
		t.Errorf("summary: want only core-lib held back:\n%s", s)
	}
	// A row of the page goes by its own fixed version: the range allows 1.2.9,
	// which fixes CVE-2026-4, but not the change's 2.4.0.
	for _, r := range pageDataOf(h, list, Page{}).Rows {
		if (len(r.HeldBy) == 1) != (r.ID == "CVE-2026-1") || len(r.NeededBy) != len(want[r.Package]) {
			t.Errorf("page: %s of %s held by %v, needed by %v", r.ID, r.Package, r.HeldBy, r.NeededBy)
		}
	}
}
