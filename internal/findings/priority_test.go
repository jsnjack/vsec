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

func TestAssess(t *testing.T) {
	policy := Policy{EPSS: 0.1, Exposure: map[string]string{"gateway": ExposureInternet, "worker": ExposureInternal}}
	open := func(location, cvss string) Finding {
		return Finding{Location: location, Shipped: true, Severity: Medium, Details: Details{CVSS: cvss}}
	}
	with := func(f Finding, change func(*Finding)) Finding { change(&f); return f }
	cases := []struct {
		name    string
		f       Finding
		want    Priority
		reasons []string
	}{
		{"not shipped", with(open("gateway", remoteTotal), func(f *Finding) { f.Shipped = false; f.KEV = true }), PriorityNone, []string{"not shipped"}},
		{"code not used", with(open("gateway", remoteTotal), func(f *Finding) { f.Reachability = ReachNotPresent }), PriorityNone, []string{"vulnerable code not used"}},
		{"CVE rejected", with(open("gateway", remoteTotal), func(f *Finding) { f.Details.Status = StatusRejected }), PriorityNone, []string{"CVE rejected"}},
		{"known exploited, internet", with(open("gateway", localTotal), func(f *Finding) { f.KEV = true; f.Details.Ransomware = true }), PriorityNow,
			[]string{"known exploited, in ransomware", "internet-facing"}},
		{"likely exploited, exposure not set", with(open("other", ""), func(f *Finding) { f.EPSS = 0.12 }), PriorityNow, []string{"EPSS 12%", "exposure not set"}},
		{"known exploited, internal", with(open("worker", remoteTotal), func(f *Finding) { f.KEV = true }), PriorityNext, []string{"known exploited", "internal only"}},
		{"EPSS below the threshold", with(open("gateway", localTotal), func(f *Finding) { f.EPSS = 0.09 }), PriorityTrack, []string{"local access needed, login needed, no user interaction"}},
		{"remote, takes data, internal", open("worker", remoteTotal), PriorityNext,
			[]string{"network, no login, no user interaction", "reads data, changes data, stops the service"}},
		{"remote denial of service, internet", open("gateway", remoteDoS), PriorityNext,
			[]string{"network, no login, no user interaction", "stops the service", "internet-facing"}},
		{"remote denial of service, internal", open("worker", remoteDoS), PriorityTrack,
			[]string{"network, no login, no user interaction", "stops the service", "internal only"}},
		{"remote, partial impact", open("gateway", remoteLow), PriorityTrack,
			[]string{"network, no login, no user interaction", "reads some data", "internet-facing"}},
		{"no vector, critical", with(open("worker", ""), func(f *Finding) { f.Severity = Critical }), PriorityNext, []string{"no CVSS vector, critical severity", "internal only"}},
		{"no vector, high, internal", with(open("worker", ""), func(f *Finding) { f.Severity = High }), PriorityTrack, []string{"no known exploitation"}},
		{"disputed", with(open("gateway", remoteTotal), func(f *Finding) { f.Details.Status = StatusDisputed; f.EPSS = 0.5 }), PriorityTrack,
			[]string{"CVE disputed", "EPSS 50%", "internet-facing"}},
		{"disputed but known exploited", with(open("gateway", remoteTotal), func(f *Finding) { f.Details.Status = StatusDisputed; f.KEV = true }), PriorityNow,
			[]string{"known exploited", "internet-facing"}},
		{"code called", with(open("gateway", localTotal), func(f *Finding) { f.Reachability = ReachCalled }), PriorityTrack,
			[]string{"local access needed, login needed, no user interaction", "vulnerable code called"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := policy.Assess(c.f)
			if a.Priority != c.want || !reflect.DeepEqual(a.Reasons, c.reasons) {
				t.Errorf("Assess = %s %q, want %s %q", a.Priority.Key(), a.Reasons, c.want.Key(), c.reasons)
			}
		})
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
