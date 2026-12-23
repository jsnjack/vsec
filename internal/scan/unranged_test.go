package scan

import (
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/messages"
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
	const none = "NVD does not list the affected versions of nginx yet."
	cases := []struct {
		name string
		p    inventory.Package
		rs   []findings.Record
		want string
	}{
		{"in a third-party RPM", inventory.Package{Name: "nginx", RPM: "nginx-custom"},
			[]findings.Record{fixed("Debian", "< 1.30.6-8"), testing44, fixed("Fedora 46 updates", "< 2:1.30.9-1.fc46"), open, fixed("Alpine", "< 1.30.9-r0"), fixed("Alpine 3", "< 1.30.9-r0"), fixed("Alpine 3", "< 1.30.9-r0"), fixed("Ubuntu 24", "< 1.24.0-2ubuntu7.23")},
			none + " This copy is inside the RPM nginx-custom. The newest version with a distribution's fix is 1.30.9: Alpine 3, Fedora 46, Fedora 44 (in testing)."},
		{"fixed nowhere", inventory.Package{Name: "nginx"}, []findings.Record{open}, none},
	}
	var texts []string
	for _, c := range cases {
		got := unrangedNote(c.p, c.rs)
		if got != c.want {
			t.Errorf("%s: %q\nwant %q", c.name, got, c.want)
		}
		texts = append(texts, got)
	}
	messages.Golden(t, "Software NVD gives no versions for", texts)
}
