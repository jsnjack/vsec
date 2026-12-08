package scan

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/store"
)

func TestImageNames(t *testing.T) {
	data := []byte("web\n\n# comment\napi   # the API\nweb\n  worker  \n")
	if got, want := imageNames(data), []string{"web", "api", "worker"}; !reflect.DeepEqual(got, want) {
		t.Errorf("imageNames = %v, want %v", got, want)
	}
}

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
		name    string
		sources []store.SourceState
		want    string // "" for no error
	}{
		{"fresh", []store.SourceState{fresh, {Name: "grype-db", CheckedAt: now.Add(-time.Hour), DataTime: now.Add(-30 * time.Hour)}}, ""},
		{"never updated", []store.SourceState{fresh, {Name: "fedora-44"}}, "fedora-44 (never updated)"},
		{"checked too long ago", []store.SourceState{{Name: "govulndb", CheckedAt: now.Add(-40 * time.Hour)}}, "govulndb (40h0m0s old)"},
		{"Grype build too old", []store.SourceState{{Name: "grype-db", CheckedAt: now, DataTime: now.Add(-6 * 24 * time.Hour)}}, "grype-db (built 144h0m0s ago)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckFresh(&store.Snapshot{Sources: tt.sources}, 36*time.Hour, now)
			switch {
			case tt.want == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Errorf("error %v, want one naming %q", err, tt.want)
			}
		})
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
