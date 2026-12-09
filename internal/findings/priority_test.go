package findings

import (
	"reflect"
	"testing"
)

const (
	remoteTotal = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	remoteDoS   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
	remoteLow   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
	localTotal  = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
)

func TestVectorAccess(t *testing.T) {
	cases := []struct {
		vector, access string
		levels         []string
	}{
		{remoteTotal, "remote, unauthenticated", []string{"high", "high", "high"}},
		{remoteDoS, "remote, unauthenticated", []string{"none", "none", "high"}},
		{remoteLow, "remote, unauthenticated", []string{"low", "none", "none"}},
		{localTotal, "local", []string{"high", "high", "high"}},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "remote, needs login", []string{"high", "none", "none"}},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", "remote, needs user action", []string{"high", "high", "none"}},
		{"", "", nil},
	}
	for _, c := range cases {
		v := ParseCVSS(c.vector)
		if got := v.Access(); got != c.access {
			t.Errorf("Access(%s) = %q, want %q", c.vector, got, c.access)
		}
		if got := v.Levels(); !reflect.DeepEqual(got, c.levels) {
			t.Errorf("Levels(%s) = %v, want %v", c.vector, got, c.levels)
		}
	}
}

func TestExposureOf(t *testing.T) {
	p := Policy{Exposure: map[string]string{"gateway": ExposureInternet, "*": ExposureInternal}}
	cases := map[string]string{
		"gateway": ExposureInternet,
		"registry.example.com/project/gateway:abc123":      ExposureInternet,
		"registry.example.com/project/gateway@sha256:abcd": ExposureInternet,
		"registry.example.com:5000/project/gateway:v1.4.2": ExposureInternet,
		"worker": ExposureInternal,
		"source": ExposureInternal,
	}
	for location, want := range cases {
		if got := p.ExposureOf(location); got != want {
			t.Errorf("ExposureOf(%q) = %q, want %q", location, got, want)
		}
	}
	if got := (Policy{}).ExposureOf("gateway"); got != "" {
		t.Errorf("ExposureOf without settings = %q, want none", got)
	}
}

func TestParseCVSS(t *testing.T) {
	cases := []struct {
		vector string
		want   Vector
	}{
		{"", Vector{}},
		{"not a vector", Vector{}},
		{remoteTotal, Vector{Known: true, AttackVector: "N", Privileges: "N", Interaction: "N", Confidentiality: LevelHigh, Integrity: LevelHigh, Availability: LevelHigh}},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", Vector{Known: true, AttackVector: "N", Privileges: "L", Interaction: "P", Confidentiality: LevelHigh, Integrity: LevelLow}},
		{"AV:N/AC:L/Au:N/C:P/I:P/A:C", Vector{Known: true, AttackVector: "N", Privileges: "N", Interaction: "N", Confidentiality: LevelLow, Integrity: LevelLow, Availability: LevelHigh}},
	}
	for _, c := range cases {
		if got := ParseCVSS(c.vector); got != c.want {
			t.Errorf("ParseCVSS(%q) = %+v, want %+v", c.vector, got, c.want)
		}
	}
}

func TestPercent(t *testing.T) {
	cases := map[float64]string{0.97: "97%", 0.29: "29%", 0.99979: "99%", 0.128: "12%", 0.123: "12%", 0.034: "3.4%", 0.01: "1%", 0.0012: "0.12%", 0.00004: "<0.01%"}
	for p, want := range cases {
		if got := Percent(p); got != want {
			t.Errorf("Percent(%v) = %q, want %q", p, got, want)
		}
	}
}
