// Package findings holds the result of matching and merges the output of all
// matchers: filters, deduplication and labels.
package findings

import (
	"strings"
	"time"
)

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
	DataFedora   = "fedora"   // vsec's Fedora advisory store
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
	SeverityFrom  string // who rated the severity: Debian, GitHub, NVD, Fedora, …; "" when unknown
	FixedIn       string // fixed version, empty when FixState is not FixAvailable
	FixState      string
	Advisory      string   // advisory that fixes it, such as FEDORA-2026-2f88b83676
	Matchers      []string // matchers that reported it
	Data          string   // DataAdvisory, DataNVD or DataFedora
	Reachability  string
	Shipped       bool   // false for test, dev and build-only packages
	Unused        string // why a package on a host is on disk but not used, such as a kernel that does not run; "" when it may be
	KEV           bool   // in CISA's known exploited vulnerabilities list
	EPSS          float64
	Paths         []string // files the package was found in
	RPM           string   // the RPM that installs this language package at all its paths: only an update of that RPM fixes it
	ThirdPartyRPM bool     // RPM is one the distribution did not build: a rebuild of it with the fixed release fixes it
	// NoDistroFix is set on an RPM's vulnerability that no update of its
	// distribution release fixes yet: who names it for the RPM's source
	// package, such as "Fedora 46 fixed it in openssl-4.0.4-1.fc46".
	NoDistroFix string
	// FixedUpstream is, with NoDistroFix, the upstream version that fixes
	// it, from NVD's data; "" when NVD names none.
	FixedUpstream string
	// FixInTesting is, with NoDistroFix, the build Fedora is testing that
	// fixes it, such as "curl-8.18.0-18.fc44"; "" when none is.
	FixInTesting string
	// FixExpected is when that build is likely to reach the users of the
	// release; zero when nothing gives a date.
	FixExpected time.Time
	// FixOutlook says, with NoDistroFix, what is known about when the fix
	// comes, in sentences.
	FixOutlook string
	FixDate    time.Time // when the fix was released; zero when unknown
	Details    Details
	GoReport   int // golang/vulndb issue the advisory was written from: GO-YYYY-<GoReport> is the same vulnerability
}

// Details describe a vulnerability: the same for every finding of one id. They
// come from the Grype database and tell how likely an attack is and what it
// could do, for the report's priority.
type Details struct {
	Description    string
	CVSS           string    // CVSS vector, such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
	CVSSScore      float64   // its base score, 0–10
	CVSSSource     string    // who scored it, such as nvd@nist.gov
	CWEs           []string  // weakness types, such as CWE-400
	EPSSPercentile float64   // share of all scored CVEs with a lower EPSS, 0–1
	KEVAdded       time.Time // when CISA listed it as known exploited
	KEVDue         time.Time // CISA's deadline for US federal agencies to fix it
	Ransomware     bool      // CISA knows of its use in ransomware campaigns
	Status         string    // StatusRejected, StatusDisputed, …; "" when active
	// Page is the web page that describes the CVE when NVD does not have it
	// yet, such as Red Hat's; "" when NVD does.
	Page string
}

// CVE record states other than active, from the Grype database.
const (
	StatusRejected  = "rejected"  // withdrawn: not a vulnerability
	StatusDisputed  = "disputed"  // the vendor or others dispute that it is one
	StatusAnalyzing = "analyzing" // still being analysed
)

// Fill sets each empty field of d from o.
func (d *Details) Fill(o Details) {
	if d.Description == "" {
		d.Description = o.Description
	}
	if d.CVSS == "" && o.CVSS != "" {
		d.CVSS, d.CVSSScore, d.CVSSSource = o.CVSS, o.CVSSScore, o.CVSSSource
	}
	if len(d.CWEs) == 0 {
		d.CWEs = o.CWEs
	}
	d.EPSSPercentile = max(d.EPSSPercentile, o.EPSSPercentile)
	if d.KEVAdded.IsZero() {
		d.KEVAdded = o.KEVAdded
	}
	if d.KEVDue.IsZero() {
		d.KEVDue = o.KEVDue
	}
	d.Ransomware = d.Ransomware || o.Ransomware
	if d.Status == "" {
		d.Status = o.Status
	}
	if d.Page == "" {
		d.Page = o.Page
	}
}

// Key identifies a finding across matchers: inventory, package version and id.
func (f Finding) Key() string {
	return f.Inventory + "\x00" + f.Ecosystem + "\x00" + f.Package + "\x00" + f.Version + "\x00" + f.ID
}

// Open reports whether the finding counts as open: present in shipped code that
// may be reached, and on a host in a package that is used.
func (f Finding) Open() bool {
	return f.Shipped && f.Unused == "" && f.Reachability != ReachNotPresent
}
