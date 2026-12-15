package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Inventory kinds.
const (
	KindImage  = "image"
	KindSource = "source"
	// KindArtifact is a file, a local image or an SBOM saved as part of a
	// release named with --as, stored by the digest of what was read.
	KindArtifact = "artifact"
	// KindHost is the running system, scanned with vsec /; it is not saved.
	KindHost = "host"
)

// Files of an inventory directory.
const (
	ManifestFile    = "manifest.json"
	SBOMFile        = "syft.json"
	GovulncheckFile = "govulncheck.json"
	ExtractDir      = "go"
	// ChangelogFile holds the CVE ids that the changelog of each RPM that owns
	// language packages names, as {"nodejs22-npm": ["CVE-2026-9496"]}:
	// what vsec 0.4 and older saved.
	ChangelogFile = "rpm-changelogs.json"
	// ChangelogCVEsFile holds the CVE ids that the changelog of each RPM
	// names, every RPM, as {"openssl-libs": ["CVE-2026-1234"]}; {} for an
	// image without RPMs. An inventory saved before vsec read every
	// changelog gets it added once (AddFile).
	ChangelogCVEsFile = "rpm-changelog-cves.json"
	// ThirdPartyFile holds the RPMs the image's distribution did not build
	// and what vsec identified inside them (ThirdParty). An inventory saved
	// before vsec read them gets it added once (AddFile).
	ThirdPartyFile = "third-party-rpms.json"
)

// Archive stores inventories on disk. An inventory, once written, never
// changes, except that a file a later vsec takes may be added once (AddFile).
type Archive struct {
	dir string
}

// NewArchive returns the archive in dir.
func NewArchive(dir string) *Archive { return &Archive{dir: dir} }

// Dir returns the archive directory.
func (a *Archive) Dir() string { return a.dir }

// FileHash is one file of an inventory.
type FileHash struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest describes one inventory and every file in it.
type Manifest struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Digest   string            `json:"digest,omitempty"`
	Refs     []string          `json:"refs,omitempty"`
	Product  string            `json:"product,omitempty"`
	Commit   string            `json:"commit,omitempty"`
	Distro   Distro            `json:"distro"`
	Created  time.Time         `json:"created"`
	Tools    map[string]string `json:"tools"`
	Files    []FileHash        `json:"files"`
	Binaries map[string]string `json:"go_binaries,omitempty"` // extract file → path in the image
	// Location is the name findings are reported under: the image name, or "source".
	Location string `json:"location"`
	// NotShipped and Vendored are the product settings the inventory was taken
	// with, so a rescan labels and matches it the same way.
	NotShipped []string  `json:"not_shipped,omitempty"`
	Vendored   []Package `json:"vendored,omitempty"`
	// TestOnly lists the packages a file names only for development and tests,
	// which no build ships: Go modules Syft found under a go.mod that does not
	// require them, and npm development dependencies.
	TestOnly []ModuleRef `json:"test_only,omitempty"`
	Dir      string      `json:"-"` // absolute directory
	// Unread says why a file a later vsec takes, such as ThirdPartyFile,
	// could not be added now; it is not saved.
	Unread string `json:"-"`
}

// ImageID returns the inventory id of an image.
func ImageID(digest string) string { return KindImage + ":" + digest }

// ArtifactID returns the inventory id of an artifact.
func ArtifactID(digest string) string { return KindArtifact + ":" + digest }

// SourceID returns the inventory id of a product commit.
func SourceID(product, commit string) string { return KindSource + ":" + product + "@" + commit }

func (a *Archive) imageDir(digest string) string {
	return filepath.Join(a.dir, "images", strings.ReplaceAll(digest, ":", "-"))
}

func (a *Archive) artifactDir(digest string) string {
	return filepath.Join(a.dir, "artifacts", strings.ReplaceAll(digest, ":", "-"))
}

func (a *Archive) sourceDir(product, commit string) string {
	return filepath.Join(a.dir, safe(product), "commits", commit)
}

func (a *Archive) releaseFile(product, release string) string {
	return filepath.Join(a.dir, safe(product), "releases", safe(release)+".json")
}

func safe(s string) string {
	return strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(s)
}

// Image returns the stored inventory of an image, or nil when there is none.
func (a *Archive) Image(digest string) (*Manifest, error) {
	return readManifest(a.imageDir(digest))
}

// Artifact returns the stored inventory of an artifact, or nil.
func (a *Archive) Artifact(digest string) (*Manifest, error) {
	return readManifest(a.artifactDir(digest))
}

// Source returns the stored inventory of a product commit, or nil.
func (a *Archive) Source(product, commit string) (*Manifest, error) {
	return readManifest(a.sourceDir(product, commit))
}

// Read reads the inventory with the given id.
func (a *Archive) Read(id string) (*Manifest, error) {
	switch {
	case strings.HasPrefix(id, KindImage+":"):
		return a.Image(strings.TrimPrefix(id, KindImage+":"))
	case strings.HasPrefix(id, KindArtifact+":"):
		return a.Artifact(strings.TrimPrefix(id, KindArtifact+":"))
	case strings.HasPrefix(id, KindSource+":"):
		rest := strings.TrimPrefix(id, KindSource+":")
		at := strings.LastIndex(rest, "@")
		if at < 0 {
			return nil, fmt.Errorf("bad inventory id %q", id)
		}
		return a.Source(rest[:at], rest[at+1:])
	}
	return nil, fmt.Errorf("bad inventory id %q", id)
}

func readManifest(dir string) (*Manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read inventory manifest: %w", err)
	}
	m := &Manifest{}
	if err := json.Unmarshal(data, m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Join(dir, ManifestFile), err)
	}
	for i := range m.TestOnly {
		if m.TestOnly[i].Ecosystem == "" {
			m.TestOnly[i].Ecosystem = Go // saved when only Go modules were recorded
		}
	}
	m.Dir = dir
	return m, nil
}

// File returns the content of a file of the inventory and checks its SHA-256.
func (m *Manifest) File(name string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(m.Dir, filepath.FromSlash(name)))
	if err != nil {
		return nil, fmt.Errorf("read %s of %s: %w", name, m.ID, err)
	}
	for _, f := range m.Files {
		if f.Name != name {
			continue
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
			return nil, fmt.Errorf("%s of %s changed: sha256 %s, manifest says %s", name, m.ID, got, f.SHA256)
		}
		return data, nil
	}
	return nil, fmt.Errorf("%s is not listed in the manifest of %s", name, m.ID)
}

// Has reports whether the manifest lists a file.
func (m *Manifest) Has(name string) bool {
	for _, f := range m.Files {
		if f.Name == name {
			return true
		}
	}
	return false
}

// Extracts lists the Go extract files, sorted.
func (m *Manifest) Extracts() []string {
	var out []string
	for _, f := range m.Files {
		if strings.HasPrefix(f.Name, ExtractDir+"/") {
			out = append(out, f.Name)
		}
	}
	sort.Strings(out)
	return out
}

// SaveImage stores an image inventory. files maps names such as syft.json or
// go/<n>.extract to their content. An existing inventory is kept as it is and
// returned.
func (a *Archive) SaveImage(ctx context.Context, m Manifest, files map[string][]byte) (*Manifest, error) {
	m.Kind, m.ID = KindImage, ImageID(m.Digest)
	return a.save(ctx, a.imageDir(m.Digest), m, files)
}

// SaveArtifact stores the inventory of an artifact by its digest.
func (a *Archive) SaveArtifact(ctx context.Context, m Manifest, files map[string][]byte) (*Manifest, error) {
	m.Kind, m.ID = KindArtifact, ArtifactID(m.Digest)
	return a.save(ctx, a.artifactDir(m.Digest), m, files)
}

// SaveSource stores the source inventory of a product commit.
func (a *Archive) SaveSource(ctx context.Context, m Manifest, files map[string][]byte) (*Manifest, error) {
	m.Kind, m.ID = KindSource, SourceID(m.Product, m.Commit)
	return a.save(ctx, a.sourceDir(m.Product, m.Commit), m, files)
}

// save writes into a temporary directory and renames it into place, so a reader
// never sees half an inventory. It saves nothing once ctx is done: files taken
// by a cancelled scan may be cut short, and an inventory is never taken again.
func (a *Archive) save(ctx context.Context, dir string, m Manifest, files map[string][]byte) (*Manifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("save inventory %s: %w", m.ID, err)
	}
	if existing, err := readManifest(dir); err != nil || existing != nil {
		return existing, err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return nil, fmt.Errorf("create archive directory: %w", err)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".new-")
	if err != nil {
		return nil, fmt.Errorf("create inventory directory: %w", err)
	}
	done := false
	defer func() {
		if !done {
			if err := os.RemoveAll(tmp); err != nil {
				traceErr("remove unfinished inventory", err)
			}
		}
	}()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	m.Files = nil
	for _, name := range names {
		data := files[name]
		path := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("create %s: %w", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", name, err)
		}
		sum := sha256.Sum256(data)
		m.Files = append(m.Files, FileHash{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))})
	}
	if m.Created.IsZero() {
		m.Created = time.Now().UTC()
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ManifestFile), append(data, '\n'), 0o644); err != nil {
		return nil, fmt.Errorf("write manifest: %w", err)
	}
	if err := os.Rename(tmp, dir); err != nil {
		// Another scan saved the same inventory first; keep theirs.
		if existing, rerr := readManifest(dir); rerr == nil && existing != nil {
			return existing, nil
		}
		return nil, fmt.Errorf("store inventory %s: %w", m.ID, err)
	}
	done = true
	m.Dir = dir
	return &m, nil
}

// AddFile adds a file to a saved inventory that lacks it, such as the
// third-party RPMs of an image saved before vsec read them, and lists it in
// the manifest. The file is written first and the manifest last, each to a
// temporary file that is renamed into place, so a reader sees either the
// old manifest or one whose file is whole. A file the manifest already lists
// is kept as it is.
func (a *Archive) AddFile(ctx context.Context, m *Manifest, name string, data []byte) (*Manifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("add %s to %s: %w", name, m.ID, err)
	}
	current, err := readManifest(m.Dir)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, fmt.Errorf("add %s to %s: the inventory is not in the archive", name, m.ID)
	}
	if current.Has(name) {
		current.Location = m.Location
		return current, nil
	}
	if err := writeAtomic(filepath.Join(m.Dir, filepath.FromSlash(name)), data); err != nil {
		return nil, fmt.Errorf("add %s to %s: %w", name, m.ID, err)
	}
	sum := sha256.Sum256(data)
	current.Files = append(current.Files, FileHash{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))})
	sort.Slice(current.Files, func(i, j int) bool { return current.Files[i].Name < current.Files[j].Name })
	manifest, err := json.MarshalIndent(current, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}
	if err := writeAtomic(filepath.Join(m.Dir, ManifestFile), append(manifest, '\n')); err != nil {
		return nil, fmt.Errorf("add %s to %s: %w", name, m.ID, err)
	}
	current.Location = m.Location
	return current, nil
}

// writeAtomic writes data to a temporary file beside path and renames it
// into place.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		return errors.Join(err, f.Close(), os.Remove(tmp))
	}
	if err := f.Close(); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return nil
}

// ReleaseImage is one image of a release.
type ReleaseImage struct {
	Name    string `json:"name"`
	Ref     string `json:"ref"`
	Digest  string `json:"digest,omitempty"`
	Missing string `json:"missing,omitempty"` // why the image could not be read
}

// ReleaseArtifact is a file, local image or SBOM of a release named with --as.
type ReleaseArtifact struct {
	Name      string `json:"name"`
	Input     string `json:"input"`     // the target as given
	Inventory string `json:"inventory"` // inventory id
}

// ReleaseRecord is what a release shipped.
type ReleaseRecord struct {
	Product   string            `json:"product"`
	Release   string            `json:"release"`
	Commit    string            `json:"commit"` // "" for a release named with --as without a directory
	Scanned   time.Time         `json:"scanned"`
	Images    []ReleaseImage    `json:"images"`
	Source    string            `json:"source"` // source inventory id, "" when there is none
	Artifacts []ReleaseArtifact `json:"artifacts,omitempty"`
	// Composed marks a release named with --as: its parts were given on the
	// command line rather than read from the product's settings.
	Composed bool `json:"composed,omitempty"`
}

// SaveRelease stores a release record. A release is saved once; a later scan of
// the same tag must find the same commit.
func (a *Archive) SaveRelease(r ReleaseRecord) error {
	path := a.releaseFile(r.Product, r.Release)
	if data, err := os.ReadFile(path); err == nil {
		var old ReleaseRecord
		if err := json.Unmarshal(data, &old); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		if old.Commit != r.Commit {
			return fmt.Errorf("release %s %s was saved at commit %s, the tag now points to %s", r.Product, r.Release, old.Commit, r.Commit)
		}
		if !missingFilled(old, r) {
			return nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create release directory: %w", err)
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("encode release: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write release: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("store release: %w", err)
	}
	return nil
}

// missingFilled reports whether the new record reads an image the old one
// recorded as missing, for example after the registry came back.
func missingFilled(old, r ReleaseRecord) bool {
	missing := map[string]bool{}
	for _, img := range old.Images {
		if img.Missing != "" {
			missing[img.Name] = true
		}
	}
	for _, img := range r.Images {
		if missing[img.Name] && img.Missing == "" {
			return true
		}
	}
	return false
}

// Release reads a release record, or nil when the release was never saved.
func (a *Archive) Release(product, release string) (*ReleaseRecord, error) {
	data, err := os.ReadFile(a.releaseFile(product, release))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read release %s %s: %w", product, release, err)
	}
	r := &ReleaseRecord{}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, fmt.Errorf("parse release %s %s: %w", product, release, err)
	}
	return r, nil
}
