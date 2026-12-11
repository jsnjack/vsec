package findings

import (
	"fmt"
	"math"
	"path"
	"strings"
)

// Exposure of an image: who can reach it.
const (
	ExposureInternet = "internet" // reachable from the internet
	ExposureInternal = "internal" // reachable only from inside the deployment
)

// DefaultEPSS is the EPSS from which exploitation counts as likely, a common
// cut-off: few scored CVEs reach it.
const DefaultEPSS = 0.1

// Policy holds the settings of the HTML report, from the [priority] table of
// the config: when exploitation counts as likely, the deadlines, and who can
// reach each image.
type Policy struct {
	EPSS      float64           // EPSS from which exploitation counts as likely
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

// Percent formats a probability for people: 12%, 3.4%, 0.12%, <0.01%. It
// rounds down, so a value never reads as the next band: 9.99% is 9.9%, not
// the 10% from which exploitation counts as likely, and a near-certain
// 99.98% does not read as 100%.
func Percent(p float64) string {
	v := 100*p + 1e-9 // 0.29 is 28.999… in floating point
	switch {
	case v >= 10:
		return fmt.Sprintf("%.0f%%", math.Floor(v))
	case v >= 1:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", math.Floor(10*v)/10), ".0") + "%"
	case v < 0.01:
		return "<0.01%"
	default:
		return fmt.Sprintf("%.2f%%", math.Floor(100*v)/100)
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
	Hard            bool // high attack complexity, or in CVSS 4 attack requirements
	Beyond          bool // the impact reaches beyond the vulnerable component (S:C; in CVSS 4 SC, SI or SA)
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
		v.Hard = metrics["AC"] == "H"
		v2 := func(x string) Level { return map[string]Level{"C": LevelHigh, "P": LevelLow}[x] }
		v.Confidentiality, v.Integrity, v.Availability = v2(metrics["C"]), v2(metrics["I"]), v2(metrics["A"])
	case metrics["VC"] != "": // version 4: impact on the vulnerable system
		v.Privileges, v.Interaction = metrics["PR"], metrics["UI"]
		v.Confidentiality, v.Integrity, v.Availability = level(metrics["VC"]), level(metrics["VI"]), level(metrics["VA"])
		v.Hard = metrics["AC"] == "H" || metrics["AT"] == "P"
		v.Beyond = level(metrics["SC"]) != LevelNone || level(metrics["SI"]) != LevelNone || level(metrics["SA"]) != LevelNone
	default:
		v.Privileges, v.Interaction = metrics["PR"], metrics["UI"]
		v.Confidentiality, v.Integrity, v.Availability = level(metrics["C"]), level(metrics["I"]), level(metrics["A"])
		v.Hard = metrics["AC"] == "H"
		v.Beyond = metrics["S"] == "C"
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

// Access says briefly who can attack, for a table cell: "remote,
// unauthenticated", "remote, needs login", "local".
func (v Vector) Access() string {
	switch {
	case !v.Known:
		return ""
	case v.AttackVector == "N" && v.Privileges != "N" && v.Privileges != "":
		return "remote, needs login"
	case v.AttackVector == "N" && v.Interaction != "N" && v.Interaction != "":
		return "remote, needs user action"
	case v.AttackVector == "N":
		return "remote, unauthenticated"
	}
	return map[string]string{"A": "adjacent network", "L": "local", "P": "physical"}[v.AttackVector]
}

// Conditions lists what an attack needs or reaches that Access leaves out: a
// login or a user's action beside the other, "hard to exploit" for a high
// attack complexity, and an impact beyond the vulnerable component, such as a
// cross-site scripting flaw that runs script in a user's browser.
func (v Vector) Conditions() []string {
	if !v.Known {
		return nil
	}
	var out []string
	remote := v.AttackVector == "N"
	login := v.Privileges == "L" || v.Privileges == "H"
	user := v.Interaction != "" && v.Interaction != "N"
	if login && !remote {
		out = append(out, "needs login")
	}
	if user && (login || !remote) {
		out = append(out, "needs user action")
	}
	if v.Hard {
		out = append(out, "hard to exploit")
	}
	if v.Beyond {
		out = append(out, "reaches beyond the vulnerable component")
	}
	return out
}

// Levels names the confidentiality, integrity and availability impact as
// high, low or none.
func (v Vector) Levels() []string {
	if !v.Known {
		return nil
	}
	name := func(l Level) string { return [...]string{"none", "low", "high"}[l] }
	return []string{name(v.Confidentiality), name(v.Integrity), name(v.Availability)}
}
