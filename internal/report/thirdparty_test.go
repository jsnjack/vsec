package report

import (
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
)

// The Scanned section lists each third-party RPM with what vsec found
// inside, and warns when it found nothing or did not read it.
func TestThirdPartyFile(t *testing.T) {
	cases := []struct {
		name string
		rpm  ThirdPartyRPM
		note string
		warn bool
	}{
		{"read", ThirdPartyRPM{Name: "nginx-custom", Version: "1.31.9-1.fc44", Distro: "Fedora Project", Checked: []string{"nginx 1.31.9", "njs 1.0.2"}, NoData: []string{"tool 2"}},
			"third-party RPM (no vendor, not Fedora Project): no distribution's data covers it; checked: nginx 1.31.9, njs 1.0.2; found, but not covered by any data: tool 2; its other files are not checked", false},
		{"nothing found", ThirdPartyRPM{Name: "app", Version: "3-1", Vendor: "Example Inc.", Distro: "Fedora Project"},
			"third-party RPM (vendor Example Inc., not Fedora Project): no distribution's data covers it; no software identified inside, so none of its files is checked", true},
		{"only the SBOM's packages", ThirdPartyRPM{Name: "app", Version: "3-1", Vendor: "Example Inc.", Owned: 14, OwnedIn: []string{"go", "npm"}},
			"third-party RPM (vendor Example Inc.): no distribution's data covers it; 14 go and npm packages in its files, checked like any other; its other files are not checked", false},
		{"not read", ThirdPartyRPM{Name: "app", Version: "3-1", Unread: "the registry no longer has it"},
			"third-party RPM (no vendor): no distribution's data covers it; what is inside was not read: the registry no longer has it", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := c.rpm.File()
			if f.Note != c.note || f.Warn != c.warn || f.Path != "RPM "+c.rpm.Name+" "+c.rpm.Version || f.Packages != len(c.rpm.Checked)+c.rpm.Owned {
				t.Errorf("File = %+v\nwant note %q, warn %v", f, c.note, c.warn)
			}
		})
	}
}

// A third-party RPM is fixed by rebuilding it from a fixed release, which
// the product does: its finding has a version step, unlike a language
// package a distribution's RPM installs, which waits for the RPM's update.
func TestThirdPartyFix(t *testing.T) {
	f := findings.Finding{Ecosystem: "binary", Package: "nginx", Version: "1.31.9", FixState: findings.FixAvailable, FixedIn: "1.30.8, 1.31.10",
		Shipped: true, RPM: "nginx-custom", ThirdPartyRPM: true}
	if got := fixText(f); got != "in third-party RPM nginx-custom, fixed upstream in 1.30.8, 1.31.10" {
		t.Errorf("fixText = %q", got)
	}
	if got := fixRoute(f); got != routePatch {
		t.Errorf("fixRoute = %q, want patch", got)
	}
	f.ThirdPartyRPM = false
	if got := fixRoute(f); got != "" {
		t.Errorf("fixRoute of a distribution RPM's package = %q, want none", got)
	}
}
