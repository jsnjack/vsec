package scan

import (
	"reflect"
	"testing"

	"github.com/jsnjack/vsec/internal/store"
)

// An id is looked up as its database writes it, whatever case it was typed
// in.
func TestNormalizeID(t *testing.T) {
	cases := map[string]string{
		" cve-2026-92389 ":        "CVE-2026-92389",
		"ghsa-ABCD-efgh-2345":     "GHSA-abcd-efgh-2345",
		"go-2026-6612":            "GO-2026-6612",
		"pysec-2026-1":            "PYSEC-2026-1",
		"fedora-2026-ECD87A4F27":  "FEDORA-2026-ecd87a4f27",
		"ALSA-2026:1":             "ALSA-2026:1",
		"DHI-pild-st7g-sgqz-4u3a": "DHI-pild-st7g-sgqz-4u3a",
	}
	for in, want := range cases {
		if got := NormalizeID(in); got != want {
			t.Errorf("NormalizeID(%q) = %q, want %q", in, got, want)
		}
	}
}

// Keep chooses what names any id of the vulnerability.
func TestKnownKeep(t *testing.T) {
	k := &Known{IDs: []string{"CVE-2026-1", "GHSA-aaaa-bbbb-cccc", "GO-2026-1"}}
	cases := []struct {
		ids  []string
		want bool
	}{
		{[]string{"GO-2026-1"}, true},
		{[]string{"ALSA-2026:1", "CVE-2026-1", "CVE-2026-2"}, true},
		{[]string{"CVE-2026-2"}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := k.Keep(c.ids); got != c.want {
			t.Errorf("Keep(%q) = %v, want %v", c.ids, got, c.want)
		}
	}
}

// Saved inventories are named as people know them, with the digest only
// where two images share a reference, and the releases that hold them.
func TestSavedNames(t *testing.T) {
	invs := []store.Inventory{
		{ID: "image:sha256:aa", Digest: "sha256:aaaaaaaaaaaaaaaaaaaa", Refs: []string{"registry.example.com/shop/web:v1"}},
		{ID: "image:sha256:bb", Digest: "sha256:bbbbbbbbbbbbbbbbbbbb", Refs: []string{"registry.example.com/shop/web:v1"}},
		{ID: "image:sha256:cc", Digest: "sha256:cccccccccccccccccccc", Refs: []string{"registry.example.com/shop/api:v1", "registry.example.com/shop/api:latest"}},
		{ID: "source:shop:0123456789abcdef", Product: "shop", Commit: "0123456789abcdef"},
		{ID: "artifact:sha256:dd"},
	}
	releases := []store.Release{
		{Product: "shop", Release: "v1", Inventories: map[string]string{"api": "image:sha256:cc", "source": "source:shop:0123456789abcdef"}},
		{Product: "shop", Release: "v1.0.1", Inventories: map[string]string{"api": "image:sha256:cc"}},
	}
	got := SavedNames(invs, releases)
	want := map[string]string{
		"image:sha256:aa":              "registry.example.com/shop/web:v1 (" + shortDigest("sha256:aaaaaaaaaaaaaaaaaaaa") + ")",
		"image:sha256:bb":              "registry.example.com/shop/web:v1 (" + shortDigest("sha256:bbbbbbbbbbbbbbbbbbbb") + ")",
		"image:sha256:cc":              "registry.example.com/shop/api:v1 in shop@v1, shop@v1.0.1",
		"source:shop:0123456789abcdef": "shop@0123456789ab in shop@v1",
		"artifact:sha256:dd":           "artifact:sha256:dd",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("names %q\nwant %q", got, want)
	}
}
