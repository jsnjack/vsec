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
		conditions     []string
	}{
		{remoteTotal, "remote, unauthenticated", []string{"high", "high", "high"}, nil},
		{remoteDoS, "remote, unauthenticated", []string{"none", "none", "high"}, nil},
		{remoteLow, "remote, unauthenticated", []string{"low", "none", "none"}, nil},
		{localTotal, "local", []string{"high", "high", "high"}, []string{"needs login"}},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "remote, needs login", []string{"high", "none", "none"}, nil},
		// bootstrap-table's CVE-2021-23472: the access says the user's action.
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "remote, needs user action", []string{"low", "none", "none"}, []string{"hard to exploit"}},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", "remote, needs login", []string{"low", "low", "none"},
			[]string{"needs user action", "reaches beyond the vulnerable component"}},
		{"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:N/SA:N", "remote, unauthenticated", []string{"high", "high", "high"},
			[]string{"hard to exploit", "reaches beyond the vulnerable component"}},
		{"AV:N/AC:H/Au:N/C:P/I:N/A:N", "remote, unauthenticated", []string{"low", "none", "none"}, []string{"hard to exploit"}},
		{"", "", nil, nil},
	}
	for _, c := range cases {
		v := ParseCVSS(c.vector)
		if got := v.Access(); got != c.access {
			t.Errorf("Access(%s) = %q, want %q", c.vector, got, c.access)
		}
		if got := v.Levels(); !reflect.DeepEqual(got, c.levels) {
			t.Errorf("Levels(%s) = %v, want %v", c.vector, got, c.levels)
		}
		if got := v.Conditions(); !reflect.DeepEqual(got, c.conditions) {
			t.Errorf("Conditions(%s) = %q, want %q", c.vector, got, c.conditions)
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
	cases := map[float64]string{0.97: "97%", 0.29: "29%", 0.99979: "99%", 0.128: "12%", 0.123: "12%", 0.034: "3.4%", 0.01: "1%", 0.0012: "0.12%", 0.00004: "<0.01%",
		// Rounded down within a band, never up into the next one.
		0.0999: "9.9%", 0.0156: "1.5%", 0.029: "2.9%", 0.00999: "0.99%", 0.00129: "0.12%"}
	for p, want := range cases {
		if got := Percent(p); got != want {
			t.Errorf("Percent(%v) = %q, want %q", p, got, want)
		}
	}
}
