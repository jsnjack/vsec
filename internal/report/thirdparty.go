package report

import (
	"fmt"
	"strings"

	"github.com/jsnjack/vsec/internal/display"
)

// ThirdPartyRPM is an RPM its place's distribution did not build, such as
// one a product builds from upstream sources. No distribution's data names
// it, so vsec checks only the software it identified inside: an all-clear
// says nothing about the rest of its files.
type ThirdPartyRPM struct {
	Location string   `json:"location"`
	Name     string   `json:"name"`
	Version  string   `json:"version"`            // version-release
	Vendor   string   `json:"vendor,omitempty"`   // the RPM's vendor; "" for none
	Distro   string   `json:"distro,omitempty"`   // the vendor of the distribution's own RPMs, such as Fedora Project
	Checked  []string `json:"checked,omitempty"`  // software found inside that NVD's data is matched for, such as "nginx 1.31.9"
	NoData   []string `json:"no_data,omitempty"`  // software found inside that no data names
	Owned    int      `json:"owned,omitempty"`    // packages of the SBOM in its files, such as a Go binary's modules, which are matched as any package
	OwnedIn  []string `json:"owned_in,omitempty"` // their ecosystems, such as go and npm
	Unread   string   `json:"unread,omitempty"`   // why what is inside was not read; "" when it was
}

// Built says who built the RPM, beside who builds the distribution's.
func (t ThirdPartyRPM) Built() string {
	by := "no vendor"
	if t.Vendor != "" {
		by = "vendor " + t.Vendor
	}
	if t.Distro == "" {
		return by
	}
	return by + ", not " + t.Distro
}

// Inside says what vsec read inside the RPM, and what it could not check.
func (t ThirdPartyRPM) Inside() string {
	if t.Unread != "" {
		return "what is inside was not read: " + t.Unread
	}
	var parts []string
	if len(t.Checked) > 0 {
		parts = append(parts, "checked: "+strings.Join(t.Checked, ", "))
	}
	if len(t.NoData) > 0 {
		parts = append(parts, "found, but not covered by any data: "+strings.Join(t.NoData, ", "))
	}
	if t.Owned > 0 {
		parts = append(parts, display.Plural(t.Owned, strings.Join(t.OwnedIn, " and ")+" packages")+" in its files, checked like any other")
	}
	if len(parts) == 0 {
		return "no software identified inside, so none of its files is checked"
	}
	return strings.Join(parts, "; ") + "; its other files are not checked"
}

// Unsure reports whether vsec checked nothing of the RPM: it did not read
// it, or found nothing it knows in it.
func (t ThirdPartyRPM) Unsure() bool {
	return t.Unread != "" || (len(t.Checked) == 0 && t.Owned == 0)
}

// File is the RPM's line in the Scanned section.
func (t ThirdPartyRPM) File() File {
	return File{
		Location:  t.Location,
		Path:      fmt.Sprintf("RPM %s %s", t.Name, t.Version),
		Ecosystem: "rpm",
		Packages:  len(t.Checked) + t.Owned,
		Note:      "third-party RPM (" + t.Built() + "): no distribution's data covers it; " + t.Inside(),
		Warn:      t.Unsure(),
	}
}

// cleanThirdParty returns a copy of rpms whose text, read from images, is
// cleaned for printing.
func cleanThirdParty(rpms []ThirdPartyRPM) []ThirdPartyRPM {
	out := make([]ThirdPartyRPM, len(rpms))
	for i, t := range rpms {
		t.Location, t.Name, t.Version, t.Vendor, t.Distro, t.Unread = clean(t.Location), clean(t.Name), clean(t.Version), clean(t.Vendor), clean(t.Distro), clean(t.Unread)
		t.Checked, t.NoData, t.OwnedIn = cleanAll(t.Checked), cleanAll(t.NoData), cleanAll(t.OwnedIn)
		out[i] = t
	}
	return out
}
