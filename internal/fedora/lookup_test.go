package fedora

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

// Fixes names every build whose update names the id as fixed, in every
// release, and an update that names no CVE by its own id.
func TestFixes(t *testing.T) {
	st := testStore(t)
	seedMatcher(t, st.DB())
	m := NewMatcher(st.DB())
	ctx := context.Background()
	cases := []struct {
		ids  []string
		want []string
	}{
		{[]string{"CVE-2026-1000"}, []string{
			"CVE-2026-1000 curl Fedora 44 updates < 8.18.0-7.fc44 FEDORA-1",
			"CVE-2026-1000 curl Fedora 44 updates < 8.18.0-9.fc44 FEDORA-2",
		}},
		{[]string{"CVE-2026-9000"}, []string{"CVE-2026-9000 bind Fedora 45 updates < 32:9.18.50-1.fc45 FEDORA-46"}},
		{[]string{"FEDORA-4"}, []string{"FEDORA-4 zlib Fedora 44 updates < 1.3.1-5.fc44 FEDORA-4"}},
		// An update that names CVEs is known by them, not its own id.
		{[]string{"FEDORA-1"}, nil},
		{nil, nil},
	}
	for _, c := range cases {
		rs, err := m.Fixes(ctx, c.ids)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rs {
			got = append(got, fmt.Sprintf("%s %s %s %s %s", r.ID, r.Package, r.Source, r.Range, r.Advisory))
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("fixes of %q:\n%q\nwant\n%q", c.ids, got, c.want)
		}
	}
}

// UpdateCVEs gives the CVEs an update names, and whether vsec knows it.
func TestUpdateCVEs(t *testing.T) {
	st := testStore(t)
	seedMatcher(t, st.DB())
	m := NewMatcher(st.DB())
	cases := []struct {
		alias string
		ids   []string
		known bool
	}{
		{"FEDORA-3", []string{"CVE-2026-3000", "CVE-2026-4000"}, true},
		{"FEDORA-4", nil, true},
		{"FEDORA-404", nil, false},
	}
	for _, c := range cases {
		ids, known, err := m.UpdateCVEs(context.Background(), c.alias)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(ids, c.ids) || known != c.known {
			t.Errorf("%s: %q known %v, want %q %v", c.alias, ids, known, c.ids, c.known)
		}
	}
}
