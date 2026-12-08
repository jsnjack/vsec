package engine

import (
	"reflect"
	"testing"

	"github.com/anchore/grype/grype/vulnerability"
)

func TestGoReleaseVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"go1.27.4-X:nodwarf5", "go1.27.4"},
		{"go1.27.4", "go1.27.4"},
		{"go1.26rc2", "go1.26rc2"},
		{"go1.25.0 X:boringcrypto", "go1.25.0"},
		{"v1.2.3", "v1.2.3"},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			if got := GoReleaseVersion(c.in); got != c.want {
				t.Errorf("GoReleaseVersion(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestPrimaryID(t *testing.T) {
	cases := []struct {
		name        string
		id          string
		related     []string
		wantID      string
		wantAliases []string
	}{
		{"CVE stays", "CVE-2026-1", []string{"GHSA-x"}, "CVE-2026-1", []string{"GHSA-x"}},
		{"CVE preferred over GHSA", "GHSA-x", []string{"CVE-2026-2", "CVE-2026-1"}, "CVE-2026-1", []string{"CVE-2026-2", "GHSA-x"}},
		{"no CVE", "GO-2026-6278", []string{"GHSA-y"}, "GO-2026-6278", []string{"GHSA-y"}},
		{"duplicates dropped", "CVE-2026-1", []string{"CVE-2026-1"}, "CVE-2026-1", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var refs []vulnerability.Reference
			for _, r := range c.related {
				refs = append(refs, vulnerability.Reference{ID: r})
			}
			id, aliases := primaryID(c.id, refs)
			if id != c.wantID || !reflect.DeepEqual(aliases, c.wantAliases) {
				t.Errorf("primaryID = %s %v, want %s %v", id, aliases, c.wantID, c.wantAliases)
			}
		})
	}
}
