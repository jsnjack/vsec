// Package findings holds the result of matching and merges the output of all
// matchers: filters, deduplication and labels.
package findings

import "strings"

// Severity orders findings; higher is worse.
type Severity int

// Severities from Grype's database and Fedora's update severities.
const (
	Unknown Severity = iota
	Negligible
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"Unknown", "Negligible", "Low", "Medium", "High", "Critical"}

func (s Severity) String() string {
	if s < Unknown || s > Critical {
		return "Unknown"
	}
	return severityNames[s]
}

// ParseSeverity reads a severity name in any case; unknown names give Unknown.
func ParseSeverity(name string) Severity {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "critical", "urgent":
		return Critical
	case "high", "important":
		return High
	case "medium", "moderate":
		return Medium
	case "low":
		return Low
	case "negligible", "none":
		return Negligible
	default:
		return Unknown
	}
}

// Matcher names, recorded on each finding.
const (
	MatcherGrype       = "grype"
	MatcherFedora      = "fedora"
	MatcherGovulncheck = "govulncheck"
	MatcherVendored    = "vendored"
)

// Data labels: where the vulnerability data of a finding comes from.
const (
	DataAdvisory = "advisory" // GitHub, Go and other advisory databases
	DataNVD      = "nvd"      // NVD CPE matching, less precise
	DataFedora   = "fedora"   // secscan's Fedora advisory store
)

// Reachability of Go findings, from govulncheck.
const (
	ReachUnknown    = ""
	ReachCalled     = "called"      // source mode: vulnerable function is called
	ReachPresent    = "present"     // binary mode: vulnerable symbol is linked
	ReachNotPresent = "not present" // vulnerable package or symbol is not linked
)

// Fix states.
const (
	FixUnknown   = ""
	FixAvailable = "fixed"     // a fixed version exists: FixedIn
	FixNone      = "no fix"    // no fix released yet
	FixWontFix   = "won't fix" // the vendor will not fix
)

// Finding is one vulnerability in one package version of one inventory.
type Finding struct {
	Inventory     string   // inventory id, empty for an unsaved scan
	Location      string   // image name, file path or "source"
	Ecosystem     string   // rpm, python, npm, go, go-stdlib, …
	Package       string   // package name; for RPMs the binary package
	Version       string   // installed version; for RPMs [epoch:]version-release
	SourcePackage string   // RPM source package name
	ID            string   // primary vulnerability id, CVE when there is one
	Aliases       []string // every other id of the same vulnerability
	Severity      Severity
	FixedIn       string // fixed version, empty when FixState is not FixAvailable
	FixState      string
	Advisory      string   // advisory that fixes it, such as FEDORA-2026-2f88b83676
	Matchers      []string // matchers that reported it
	Data          string   // DataAdvisory, DataNVD or DataFedora
	Reachability  string
	Shipped       bool // false for test, dev and build-only packages
	KEV           bool // in CISA's known exploited vulnerabilities list
	EPSS          float64
	Paths         []string // files the package was found in
}

// Key identifies a finding across matchers: inventory, package version and id.
func (f Finding) Key() string {
	return f.Inventory + "\x00" + f.Ecosystem + "\x00" + f.Package + "\x00" + f.Version + "\x00" + f.ID
}

// Open reports whether the finding counts as open: present in shipped code that
// may be reached.
func (f Finding) Open() bool {
	return f.Shipped && f.Reachability != ReachNotPresent
}
