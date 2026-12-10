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
}

// Distro is the operating system of an image.
type Distro struct {
	ID      string // os-release ID, such as fedora
	Version string // os-release VERSION_ID, such as 44
}
