package findings

import (
	"fmt"
	"strings"
)

// Record is a record of the vulnerability data that names a package an
// inventory holds, at any version: the evidence for why a vulnerability is
// reported for that package or is not. A record the data holds without an
// installed package, as a lookup by id returns it, has no Version.
type Record struct {
	Finding // the package, and the record's ids, fix and advisory as a finding of it carries them
	// Source names the data the record comes from: "Fedora 44 updates" for
	// vsec's own Fedora data, a Grype provider such as "GitHub", "NVD" or
	// "Debian 12", or "the Go vulnerability database".
	Source string
	// Range is the versions the record says are affected, such as
	// "< 0:8.18.0-16.fc44"; "" when it gives none.
	Range string
	// Affected is set when the installed version is in Range: the matcher
	// that read the record matched it.
	Affected bool
	// Note says how the record ties the vulnerability to a package when it
	// gives no range, such as the RPM's changelog naming it.
	Note string
	// Undecided is set when the record ties the vulnerability to the package
	// but no data gives versions to compare, as when Red Hat names it for a
	// Fedora RPM's source package and NVD has not analysed it: vsec cannot
	// tell.
	Undecided bool
}

// SetAside is a match that a rule kept out of the findings, and why.
type SetAside struct {
	Finding
	Reason string
}

// AsideGrypeFedora is why Merge sets aside Grype's matches of the RPMs of an
// image whose Fedora release vsec has data for: vsec's own Fedora data
// decides them, and Grype's copy of Fedora's data is a cross-check.
const AsideGrypeFedora = "only Grype's copy of Fedora's data matches it, a cross-check; vsec's own Fedora data decides the RPMs of Fedora images"

// asideOwnedByRPM says why Merge sets aside a match of a language package
// that an RPM installs.
func asideOwnedByRPM(rpm string, fedoraData bool) string {
	if fedoraData {
		return fmt.Sprintf("the RPM %s installs this package, and Fedora's data for that RPM decides: Fedora fixes with patches and keeps the version", rpm)
	}
	return fmt.Sprintf("the RPM %s installs this package; without Fedora data for the image's release, the RPM's own findings stand for it", rpm)
}

// CVECount counts the CVE ids among ids. A record whose ids hold more than
// one CVE, such as a distribution's advisory, covers several
// vulnerabilities, and its ids are not aliases of each other.
func CVECount(ids []string) int {
	n := 0
	for _, id := range ids {
		if strings.HasPrefix(id, "CVE-") {
			n++
		}
	}
	return n
}

// PackageKey identifies a package version of an ecosystem, with Grype's and
// govulncheck's spellings of a Go version made equal.
func PackageKey(ecosystem, name, version string) string { return pkgKey(ecosystem, name, version) }
