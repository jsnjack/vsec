package scan

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/releases"
	"github.com/jsnjack/vsec/internal/store"
)

func TestImageName(t *testing.T) {
	tests := map[string]string{
		"registry.example.com/team/web:v1":             "web",
		"registry.example.com:5000/web@sha256:abc":     "web",
		"registry.example.com:5000/team/web:v1@sha256": "web",
		"fedora":        "fedora",
		"fedora:44":     "fedora",
		"quay.io/a/b/c": "c",
	}
	for ref, want := range tests {
		if got := ImageName(ref); got != want {
			t.Errorf("ImageName(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestCheckFresh(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	fresh := store.SourceState{Name: "govulndb", CheckedAt: now.Add(-time.Hour)}
	tests := []struct {
		name      string
		sources   []store.SourceState
		wantErr   string // "" for no error
		wantStale map[int]string
	}{
		{"fresh", []store.SourceState{fresh, {Name: "grype-db", CheckedAt: now.Add(-time.Hour), DataTime: now.Add(-30 * time.Hour)}, {Name: "fedora-44", CheckedAt: now}}, "", map[int]string{}},
		{"Go database never updated", []store.SourceState{{Name: "govulndb"}}, "govulndb (never updated)", nil},
		{"checked too long ago", []store.SourceState{{Name: "govulndb", CheckedAt: now.Add(-40 * time.Hour)}}, "govulndb (40h0m0s old)", nil},
		{"Grype build too old", []store.SourceState{{Name: "grype-db", CheckedAt: now, DataTime: now.Add(-6 * 24 * time.Hour)}}, "grype-db (built 144h0m0s ago)", nil},
		{"stale Fedora releases do not stop a scan", []store.SourceState{fresh, {Name: "fedora-43"}, {Name: "fedora-44", CheckedAt: now.Add(-50 * time.Hour)}}, "",
			map[int]string{43: "never updated", 44: "50h0m0s old"}},
		{"package releases never stop a scan", []store.SourceState{fresh, {Name: releases.SourceID}}, "", map[int]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stale, err := CheckFresh(&store.Snapshot{Sources: tt.sources}, 36*time.Hour, now)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("error %v, want one naming %q", err, tt.wantErr)
			}
			if tt.wantErr == "" && !reflect.DeepEqual(stale, tt.wantStale) {
				t.Errorf("stale Fedora %v, want %v", stale, tt.wantStale)
			}
		})
	}
}

// A scan updates the data when the last update is older than max_age, and
// when a source the scan would refuse could not be refreshed, but not for a
// Fedora release that only warns.
func TestUpdateReason(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	fresh := []store.SourceState{{Name: "grype-db", CheckedAt: now.Add(-time.Hour)}, {Name: "govulndb", CheckedAt: now.Add(-time.Hour)}}
	tests := []struct {
		name string
		snap *store.Snapshot
		want string
	}{
		{"no data", nil, "no vulnerability data yet"},
		{"fresh", &store.Snapshot{Time: now.Add(-time.Hour), Sources: fresh}, ""},
		{"updated too long ago", &store.Snapshot{Time: now.Add(-4*time.Hour - 30*time.Minute), Sources: fresh}, "last updated 4h30m ago"},
		{"updated whole hours ago", &store.Snapshot{Time: now.Add(-5 * time.Hour), Sources: fresh}, "last updated 5h ago"},
		{"a source the last update could not refresh", &store.Snapshot{Time: now.Add(-time.Hour),
			Sources: []store.SourceState{fresh[0], {Name: "govulndb", CheckedAt: now.Add(-5 * time.Hour)}}}, "govulndb (5h0m0s old)"},
		{"a Fedora release the last update could not refresh", &store.Snapshot{Time: now.Add(-time.Hour),
			Sources: append(slices.Clone(fresh), store.SourceState{Name: "fedora-41", CheckedAt: now.Add(-50 * time.Hour)})}, ""},
	}
	for _, tt := range tests {
		got := UpdateReason(tt.snap, 4*time.Hour, now)
		if tt.want == "" && got != "" || tt.want != "" && !strings.Contains(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestGroupInventories(t *testing.T) {
	invs := []store.Inventory{
		{ID: "image:sha256:base"},
		{ID: "image:sha256:loose"},
		{ID: "image:sha256:web1"},
		{ID: "source:app@c1", Product: "app"},
		{ID: "source:app@c9", Product: "app"},
		{ID: "source:tool@t1", Product: "tool"},
	}
	releases := []store.Release{
		{Product: "app", Release: "v1", Inventories: map[string]string{"source": "source:app@c1", "web": "image:sha256:web1", "base": "image:sha256:base"}},
		{Product: "tool", Release: "t1", Inventories: map[string]string{"source": "source:tool@t1", "base": "image:sha256:base"}},
	}
	groups, order := groupInventories(invs, releases)
	if want := []string{"app", "tool", "Images"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	want := map[string][]string{
		"app":    {"image:sha256:base", "image:sha256:web1", "source:app@c1", "source:app@c9"},
		"tool":   {"source:tool@t1"},
		"Images": {"image:sha256:loose"},
	}
	for name, ids := range want {
		if got := groups[name].ids; !reflect.DeepEqual(got, ids) {
			t.Errorf("group %s holds %v, want %v", name, got, ids)
		}
	}
	if groups["app"].releases != 1 || groups["tool"].releases != 1 {
		t.Errorf("release counts app %d, tool %d", groups["app"].releases, groups["tool"].releases)
	}
}

func TestGlobEscape(t *testing.T) {
	tests := map[string]string{
		"build":        "build",
		"a[1]/b*c?":    `a\[1\]/b\*c\?`,
		`x{y}\z`:       `x\{y\}\\z`,
		"node_modules": "node_modules",
	}
	for in, want := range tests {
		if got := globMeta.ReplaceAllString(in, `\$0`); got != want {
			t.Errorf("escape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFedoraRelease(t *testing.T) {
	rpm := func(versions ...string) []inventory.Package {
		var out []inventory.Package
		for _, v := range versions {
			out = append(out, inventory.Package{Ecosystem: inventory.RPM, Name: "p", Version: v})
		}
		return append(out, inventory.Package{Ecosystem: inventory.Python, Name: "requests", Version: "2.32.0.fc1"})
	}
	fedora := func(v string) inventory.Distro { return inventory.Distro{ID: "fedora", Version: v} }
	tests := []struct {
		name     string
		distro   inventory.Distro
		pkgs     []inventory.Package
		want     int
		wantNote string
	}{
		{"release image", fedora("44"), rpm("8.18.0-6.fc44", "2.43-9.fc44.1", "1.0-1.fc43"), 44, ""},
		{"rawhide with older builds", fedora("46"), rpm("1-1.fc46", "1-1.fc46", "1-1.fc45"), 46, ""},
		{"no RPMs at all", fedora("44"), nil, 44, ""},
		{"ELN says Fedora but has no Fedora builds", fedora("42"), rpm("1-1.eln150", "2-1.eln150"), 0, "none of its 2 RPMs is a Fedora build"},
		{"one Fedora build does not make ELN Fedora", fedora("42"), rpm("1-1.eln150", "2-1.eln150", "3-1.eln150", "4-1.fc42"), 0, "only 1 of its 4 RPMs is a Fedora build"},
		{"a few RPMs without a release tag", fedora("44"), rpm("44-1", "44-1", "1-1.fc44", "2-1.fc44", "3-1.fc43"), 44, ""},
		{"no os-release and mostly other builds", inventory.Distro{}, rpm("1-1.eln150", "2-1.eln150", "3-1.fc42"), 0, ""},
		{"version is not a number and mostly other builds", fedora("eln"), rpm("1-1.eln150", "2-1.eln150", "3-1.fc42"), 0, "its RPMs are not Fedora builds"},
		{"no os-release", inventory.Distro{}, rpm("1-1.fc44", "1-1.fc44", "1-1.fc43"), 44, "Fedora 44 assumed from the release tags of 2 of 3 RPMs"},
		{"version is not a number", fedora("rawhide"), rpm("1-1.fc46"), 46, `Fedora "rawhide" is not a release number; Fedora 46 assumed`},
		{"other distribution", inventory.Distro{ID: "rhel", Version: "9"}, rpm("1-1.el9"), 0, ""},
		{"no distro and no Fedora builds", inventory.Distro{}, rpm("1-1.el9"), 0, ""},
		{"tag needs a separator", inventory.Distro{}, rpm("1-1.fc44x"), 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, note := fedoraRelease(tt.distro, tt.pkgs)
			if got != tt.want {
				t.Errorf("release %d, want %d", got, tt.want)
			}
			if (tt.wantNote == "") != (note == "") || !strings.Contains(note, tt.wantNote) {
				t.Errorf("note %q, want one containing %q", note, tt.wantNote)
			}
		})
	}
}
