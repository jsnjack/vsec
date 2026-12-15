package report

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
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
