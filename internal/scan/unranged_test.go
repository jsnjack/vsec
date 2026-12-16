package scan

import (
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// The note names the newest version any distribution fixed the software in,
// and who did, those still testing it last; older versions fixed with
// patches and those not fixed say nothing.
func TestUnrangedNote(t *testing.T) {
	fixed := func(source, rng string) findings.Record {
		return findings.Record{Finding: findings.Finding{FixState: findings.FixAvailable}, Source: source, Range: rng}
	}
	testing44 := findings.Record{Finding: findings.Finding{FixState: findings.FixNone, FixInTesting: "nginx-1.30.9-2.fc44"}, Source: "Fedora 44 testing", Range: "< 2:1.30.9-2.fc44"}
	open := findings.Record{Finding: findings.Finding{FixState: findings.FixNone}, Source: "SUSE 16"}
	const none = " for it yet, so vsec cannot tell whether this version is affected"
	cases := []struct {
		name string
		p    inventory.Package
		rs   []findings.Record
		want string
	}{
		{"in a third-party RPM", inventory.Package{Name: "nginx", RPM: "nginx-custom"},
			[]findings.Record{fixed("Debian", "< 1.30.6-8"), testing44, fixed("Fedora 46 updates", "< 2:1.30.9-1.fc46"), open, fixed("Alpine", "< 1.30.9-r0"), fixed("Alpine 3", "< 1.30.9-r0"), fixed("Alpine 3", "< 1.30.9-r0"), fixed("Ubuntu 24", "< 1.24.0-2ubuntu7.23")},
			"gives no versions of nginx, here inside the RPM nginx-custom," + none + "; the newest version a distribution fixed it in is 1.30.9: Alpine 3, Fedora 46, Fedora 44 (in testing)"},
		{"fixed nowhere", inventory.Package{Name: "nginx"}, []findings.Record{open}, "gives no versions of nginx" + none},
	}
	for _, c := range cases {
		if got := unrangedNote(c.p, c.rs); got != c.want {
			t.Errorf("%s: %q\nwant %q", c.name, got, c.want)
		}
	}
}
