// Package inventory takes, stores and reads inventories: the list of what one image
// or one commit ships.
package inventory

// Ecosystems of packages, as vsec names them. Syft's other package types keep
// Syft's own name, such as terraform.
const (
	RPM      = "rpm"
	Python   = "python"
	NPM      = "npm"
	Go       = "go"
	GoStdlib = "go-stdlib"
	Rust     = "rust"
	Ruby     = "ruby"
	PHP      = "php"
	Java     = "java"
	DotNet   = "dotnet"
	Dart     = "dart"
	Swift    = "swift"
	Elixir   = "elixir"
	Actions  = "actions" // GitHub Actions used by workflows
	Binary   = "binary"
	Other    = "other"
)

// ModuleRef names one package version listed under one file: a Go module or an
// npm package.
type ModuleRef struct {
	File string `json:"file"` // as in Package.Paths, such as /src/backend/go.mod
	// Ecosystem is Go or NPM. Manifests saved before npm entries were recorded
	// leave it out, and reading them fills in Go.
	Ecosystem string `json:"ecosystem,omitempty"`
	Module    string `json:"module"`
	Version   string `json:"version"`
}

// Package is one package of an inventory, independent of Syft's types so that
// matchers other than Grype can read it.
type Package struct {
	Ecosystem string
	Name      string
	Version   string   // for RPMs version-release, without the epoch
	Epoch     *int     // RPM epoch, nil when the package has none
	Arch      string   // RPM architecture
	SourceRPM string   // RPM source package file name, such as curl-8.18.0-6.fc44.src.rpm
	PURL      string   // package URL
	Paths     []string // files the package was found in
	RPM       string   // the RPM that owns a language package's files, such as nodejs22-npm; "" for none
	Shipped   bool     // false for test, dev and build-only packages
	CPEs      []string // for software identified inside a third-party RPM: the CPEs NVD's data names it by
	NeededBy  []Need   // the packages beside it that need it, where its metadata or lockfile records them
}

// Need is one package's requirement for another.
type Need struct {
	Name, Version string // the package that needs it
	// Requires is the range it declares, such as "<6.0.0,>=5.2.0"; "*" for
	// any version and "" when the lockfile does not record it.
	Requires string
	// Marker is the environment the requirement is limited to, such as
	// python_version < "3.11"; whether it applies here is not known.
	Marker string
}

// ThirdParty lists the RPMs of an image that its distribution did not build,
// such as one a product builds from upstream sources, and the software vsec
// identified inside them. Distribution data names only the distribution's
// own RPMs, so nothing else matches such an RPM.
type ThirdParty struct {
	Vendor string          `json:"distribution_vendor"` // the vendor of the distribution's own RPMs, such as Fedora Project
	RPMs   []ThirdPartyRPM `json:"rpms"`
	// Unread is set for an inventory saved before vsec read what is inside
	// such RPMs: Inside is then empty.
	Unread bool `json:"-"`
}

// ThirdPartyRPM is one RPM its image's distribution did not build.
type ThirdPartyRPM struct {
	Name    string       `json:"name"`
	Version string       `json:"version"` // version-release
	Vendor  string       `json:"vendor,omitempty"`
	Inside  []Identified `json:"inside"`
}

// Identified is software identified in the files of a third-party RPM, by
// a Syft binary classifier or one of vsec's own.
type Identified struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	CPEs    []string `json:"cpes,omitempty"` // none when NVD's data has no CPE for it
	PURL    string   `json:"purl,omitempty"`
	Paths   []string `json:"paths"`
	FoundBy string   `json:"found_by"` // the classifier, such as nginx-binary
}

// Packages returns what was identified inside the RPMs as packages to
// match, each with the RPM that owns it.
func (t ThirdParty) Packages() []Package {
	var out []Package
	for _, r := range t.RPMs {
		for _, in := range r.Inside {
			out = append(out, Package{Ecosystem: Binary, Name: in.Name, Version: in.Version, PURL: in.PURL, Paths: in.Paths, RPM: r.Name, Shipped: true, CPEs: in.CPEs})
		}
	}
	return out
}

// Distro is the operating system of an image.
type Distro struct {
	ID      string // os-release ID, such as fedora
	Version string // os-release VERSION_ID, such as 44
}
