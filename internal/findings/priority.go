package findings

import (
	"fmt"
	"math"
	"path"
	"strings"
)

// Priority says how urgent a finding is, from how likely an attack is, what it
// could do and who can reach the image: CISA's SSVC decision tree, reduced to
// the signals secscan has.
type Priority int

// Priorities, lowest first.
const (
	PriorityNone  Priority = iota // not affected: not shipped, code not used or CVE rejected
	PriorityTrack                 // fix with the routine rebuild or upgrade, or accept with a reason
	PriorityNext                  // fix before the next release
	PriorityNow                   // fix and release outside the normal schedule
)

var priorityKeys = []string{"not-affected", "track", "next-release", "act-now"}

// Key names the priority in data and URLs: act-now, next-release, track or
// not-affected.
func (p Priority) Key() string {
	if p < PriorityNone || p > PriorityNow {
		return priorityKeys[PriorityNone]
	}
	return priorityKeys[p]
}

// Exposure of an image: who can reach it.
const (
	ExposureInternet = "internet" // reachable from the internet
	ExposureInternal = "internal" // reachable only from inside the deployment
)

// DefaultEPSS is the EPSS from which a finding counts as likely exploited, a
// common cut-off: few scored CVEs reach it.
const DefaultEPSS = 0.1

// Policy holds the settings that decide priorities and deadlines.
type Policy struct {
	EPSS      float64           // EPSS from which a finding counts as likely exploited
	Deadlines map[Severity]int  // days to fix an open finding, counted from first seen
	Exposure  map[string]string // location → ExposureInternet or ExposureInternal; "*" for the rest
}

// DefaultPolicy is the policy without settings: every image may be exposed and
// there are no deadlines.
func DefaultPolicy() Policy { return Policy{EPSS: DefaultEPSS} }

// ExposureOf returns who can reach a location: the setting for its name, for
// its image name without registry and tag, or for "*"; "" when none is set.
func (p Policy) ExposureOf(location string) string {
	if e, ok := p.Exposure[location]; ok {
		return e
	}
	name := location
	if i := strings.Index(name, "@"); i >= 0 {
		name = name[:i]
	}
	name = path.Base(name)
	if i := strings.LastIndex(name, ":"); i >= 0 {
		name = name[:i]
	}
	if e, ok := p.Exposure[name]; ok {
		return e
	}
	return p.Exposure["*"]
}

// Assessment is a finding's priority with the signals that decided it.
type Assessment struct {
	Priority Priority
	Reasons  []string // most important first
	Exposure string   // ExposureInternet, ExposureInternal or "" when not set
}

// Assess decides a finding's priority:
//
//   - Not affected when it is not shipped, its vulnerable code is not used or
//     its CVE was rejected.
//   - Act now when it is exploited (KEV, or EPSS at or above the policy's) and
//     the image may be reached from the internet; next release when the image
//     is internal.
//   - Otherwise next release when anyone on the network can exploit it without
//     a login or a user's help and it exposes or changes data, or stops an
//     internet-facing service; with no CVSS vector, when it is critical, or
//     high in an internet-facing image.
//   - Otherwise track.
//
// A disputed CVE that is not known exploited is tracked at most. An image
// without an exposure setting counts as internet-facing.
func (p Policy) Assess(f Finding) Assessment {
	a := Assessment{Exposure: p.ExposureOf(f.Location)}
	switch {
	case !f.Shipped:
		a.Reasons = []string{"not shipped"}
		return a
	case f.Reachability == ReachNotPresent:
		a.Reasons = []string{"vulnerable code not used"}
		return a
	case f.Details.Status == StatusRejected:
		a.Reasons = []string{"CVE rejected"}
		return a
	}
	exposed := a.Exposure != ExposureInternal
	where := "exposure not set"
	switch a.Exposure {
	case ExposureInternet:
		where = "internet-facing"
	case ExposureInternal:
		where = "internal only"
	}
	var exploited []string
	if f.KEV {
		kev := "known exploited"
		if f.Details.Ransomware {
			kev += ", in ransomware"
		}
		exploited = append(exploited, kev)
	}
	if p.EPSS > 0 && f.EPSS >= p.EPSS {
		exploited = append(exploited, "EPSS "+Percent(f.EPSS))
	}
	v := ParseCVSS(f.Details.CVSS)
	switch {
	case len(exploited) > 0 && exposed:
		a.Priority, a.Reasons = PriorityNow, append(exploited, where)
	case len(exploited) > 0:
		a.Priority, a.Reasons = PriorityNext, append(exploited, where)
	case v.Known && v.Remote():
		switch {
		case v.Confidentiality == LevelHigh || v.Integrity == LevelHigh:
			a.Priority, a.Reasons = PriorityNext, []string{v.Attack(), v.Impact()}
		case v.Availability == LevelHigh && exposed:
			a.Priority, a.Reasons = PriorityNext, []string{v.Attack(), v.Impact(), where}
		default:
			a.Priority, a.Reasons = PriorityTrack, []string{v.Attack(), v.Impact(), where}
		}
	case v.Known:
		a.Priority, a.Reasons = PriorityTrack, []string{v.Attack()}
	case f.Severity == Critical || (f.Severity == High && exposed):
		a.Priority, a.Reasons = PriorityNext, []string{"no CVSS vector, " + strings.ToLower(f.Severity.String()) + " severity", where}
	default:
		a.Priority, a.Reasons = PriorityTrack, []string{"no known exploitation"}
	}
	if f.Details.Status == StatusDisputed && !f.KEV && a.Priority > PriorityTrack {
		a.Priority = PriorityTrack
		a.Reasons = append([]string{"CVE disputed"}, a.Reasons...)
	}
	if f.Reachability == ReachCalled {
		a.Reasons = append(a.Reasons, "vulnerable code called")
	}
	return a
}

// Percent formats a probability for people: 12%, 3.4%, 0.12%, <0.01%. From
// 10% it rounds down, so a near-certain 99.98% does not read as 100%.
func Percent(p float64) string {
	v := 100*p + 1e-9 // 0.29 is 28.999… in floating point
	switch {
	case v >= 10:
		return fmt.Sprintf("%.0f%%", math.Floor(v)) // rounded down: 0.9998 is not 100%
	case v >= 1:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0") + "%"
	case v < 0.01:
		return "<0.01%"
	default:
		return fmt.Sprintf("%.2f%%", v)
	}
}

// Level is a CVSS impact level.
type Level int

// Impact levels: none, low (partial) and high (total).
const (
	LevelNone Level = iota
	LevelLow
	LevelHigh
)

// Vector is what a CVSS vector says about an attack and its impact.
type Vector struct {
	Known           bool
	AttackVector    string // N network, A adjacent network, L local, P physical
	Privileges      string // N none, L low, H high
	Interaction     string // N none, R/P/A some
	Confidentiality Level
	Integrity       Level
	Availability    Level
}

// ParseCVSS reads a CVSS vector of version 2, 3 or 4. An empty or unreadable
// vector gives a Vector that is not Known.
func ParseCVSS(s string) Vector {
	var v Vector
	if s == "" {
		return v
	}
	metrics := map[string]string{}
	for _, part := range strings.Split(s, "/") {
		k, val, ok := strings.Cut(part, ":")
		if ok {
			metrics[k] = val
		}
	}
	v.AttackVector = metrics["AV"]
	if v.AttackVector == "" {
		return v
	}
	v.Known = true
	switch {
	case metrics["Au"] != "": // version 2: authentication, no user interaction metric
		v.Privileges = map[string]string{"N": "N", "S": "L", "M": "H"}[metrics["Au"]]
		v.Interaction = "N"
		v2 := func(x string) Level { return map[string]Level{"C": LevelHigh, "P": LevelLow}[x] }
		v.Confidentiality, v.Integrity, v.Availability = v2(metrics["C"]), v2(metrics["I"]), v2(metrics["A"])
	case metrics["VC"] != "": // version 4: impact on the vulnerable system
		v.Privileges, v.Interaction = metrics["PR"], metrics["UI"]
		v.Confidentiality, v.Integrity, v.Availability = level(metrics["VC"]), level(metrics["VI"]), level(metrics["VA"])
	default:
		v.Privileges, v.Interaction = metrics["PR"], metrics["UI"]
		v.Confidentiality, v.Integrity, v.Availability = level(metrics["C"]), level(metrics["I"]), level(metrics["A"])
	}
	return v
}

func level(s string) Level {
	switch s {
	case "H":
		return LevelHigh
	case "L":
		return LevelLow
	}
	return LevelNone
}

// Remote reports whether anyone on the network can attack without a login or
// a user's help: what makes an attack automatable.
func (v Vector) Remote() bool {
	return v.AttackVector == "N" && v.Privileges == "N" && v.Interaction == "N"
}

// Attack describes who can attack: "network, no login, no user interaction".
func (v Vector) Attack() string {
	if !v.Known {
		return ""
	}
	parts := []string{map[string]string{"N": "network", "A": "adjacent network only", "L": "local access needed", "P": "physical access needed"}[v.AttackVector]}
	switch v.Privileges {
	case "N":
		parts = append(parts, "no login")
	case "L", "H":
		parts = append(parts, "login needed")
	}
	switch v.Interaction {
	case "N":
		parts = append(parts, "no user interaction")
	case "":
	default:
		parts = append(parts, "user interaction needed")
	}
	return strings.Join(parts, ", ")
}

// Impact describes what an attack could do: "reads and changes data, stops the
// service"; partial effects are marked.
func (v Vector) Impact() string {
	if !v.Known {
		return ""
	}
	var parts []string
	for _, x := range []struct {
		l          Level
		full, part string
	}{
		{v.Confidentiality, "reads data", "reads some data"},
		{v.Integrity, "changes data", "changes some data"},
		{v.Availability, "stops the service", "slows the service"},
	} {
		switch x.l {
		case LevelHigh:
			parts = append(parts, x.full)
		case LevelLow:
			parts = append(parts, x.part)
		}
	}
	if len(parts) == 0 {
		return "no direct impact"
	}
	return strings.Join(parts, ", ")
}
