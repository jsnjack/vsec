package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/govuln"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/registry"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"
)

// ImageName returns the short name of an image reference: its last path element
// without tag or digest.
func ImageName(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	if i := strings.Index(ref, ":"); i >= 0 {
		ref = ref[:i]
	}
	return ref
}

// fetchImage resolves ref and returns its saved inventory, taking it first when
// the archive does not have it. stored reports whether it was already there.
func fetchImage(ctx context.Context, env *Env, ref, name string, task *display.Task) (m *inventory.Manifest, stored bool, err error) {
	var done atomic.Int64
	var total int64
	progress := func(n int64) {
		v := done.Add(n)
		if total > 0 {
			task.Progress(int(v>>20), int(total>>20), "MB")
		}
	}
	// A digest names one image for good, so the archive answers without the
	// registry, which may have deleted the image since.
	if digest := refDigest(ref); digest != "" {
		if m, err := archivedImage(env, digest, name); err != nil || m != nil {
			if err == nil {
				m, err = completeImage(ctx, env, m, ref, nil, task)
			}
			return m, m != nil, err
		}
	}
	task.Status("resolving")
	img, err := env.Registry.Resolve(ctx, ref, progress)
	if err != nil {
		return nil, false, err
	}
	if m, err := archivedImage(env, img.Digest, name); err != nil || m != nil {
		if err == nil {
			m, err = completeImage(ctx, env, m, ref, img, task)
		}
		return m, m != nil, err
	}
	if total, err = registry.Size(img.Image); err != nil {
		return nil, false, err
	}
	binDir, err := os.MkdirTemp("", "vsec-bin-")
	if err != nil {
		return nil, false, fmt.Errorf("create binary directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(binDir); err != nil {
			traceErr("remove Go binaries", err)
		}
	}()
	s, bins, err := engine.CatalogImage(ctx, img.Image, ref, img.Digest, binDir, env.Version, task.Status)
	if err != nil {
		return nil, false, err
	}
	man := inventory.Manifest{Digest: img.Digest, Refs: []string{ref}, Distro: s.Distro(), Location: name, Tools: toolVersions(env.Version)}
	files, err := imageFiles(ctx, s, bins, &man, task)
	if err != nil {
		return nil, false, err
	}
	m, err = env.Archive.SaveImage(ctx, man, files)
	if err != nil {
		return nil, false, err
	}
	if err := env.Store.SaveInventory(ctx, indexRow(m, env.Archive)); err != nil {
		return nil, false, err
	}
	return m, false, nil
}

// completeImage adds to an image inventory saved by an earlier vsec what
// this one takes too: the RPMs the distribution did not build with what is
// inside them, and the CVE ids every RPM's changelog names. They are read
// from the image, from the registry and the layer cache, only when the SBOM
// lists RPMs to read; an image without gets them from its SBOM alone. An
// image the registry no longer has keeps its inventory as it was, with
// m.Unread saying why: the scan matches what it has. img is the image when
// the caller resolved it already.
func completeImage(ctx context.Context, env *Env, m *inventory.Manifest, ref string, img *registry.Image, task *display.Task) (*inventory.Manifest, error) {
	needThirdParty, needChangelogs := !m.Has(inventory.ThirdPartyFile), !m.Has(inventory.ChangelogCVEsFile)
	if !needThirdParty && !needChangelogs {
		return m, nil
	}
	data, err := m.File(inventory.SBOMFile)
	if err != nil {
		return nil, err
	}
	s, err := engine.ReadSBOM(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("read SBOM of %s: %w", m.ID, err)
	}
	t, changelogs := s.ThirdParty(), map[string][]string{}
	readThirdParty := needThirdParty && len(t.RPMs) > 0
	readChangelogs := needChangelogs && slices.ContainsFunc(s.Packages(), func(p inventory.Package) bool { return p.Ecosystem == inventory.RPM })
	if readThirdParty || readChangelogs {
		saved, err := readSaved(ctx, env, m, ref, img, s, readThirdParty, readChangelogs, task)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			// What needs no image is added all the same: the third-party
			// file of an image whose RPMs are all its distribution's.
			slog.Debug("read the saved image again", "image", ref, "error", err)
			m.Unread = err.Error()
			if !needThirdParty || readThirdParty {
				return m, nil
			}
			needChangelogs = false
		} else {
			if readThirdParty {
				t = *saved.ThirdParty
			}
			if readChangelogs && saved.Changelogs != nil {
				changelogs = saved.Changelogs
			}
		}
	}
	if needThirdParty {
		enc, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}
		unread := m.Unread
		if m, err = env.Archive.AddFile(ctx, m, inventory.ThirdPartyFile, enc); err != nil {
			return nil, err
		}
		m.Unread = unread
	}
	if needChangelogs {
		enc, err := json.Marshal(changelogs)
		if err != nil {
			return nil, err
		}
		if m, err = env.Archive.AddFile(ctx, m, inventory.ChangelogCVEsFile, enc); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// readSaved reads from a saved image what its inventory lacks.
func readSaved(ctx context.Context, env *Env, m *inventory.Manifest, ref string, img *registry.Image, s *engine.SBOM, thirdParty, changelogs bool, task *display.Task) (engine.Saved, error) {
	if img == nil {
		if env.Registry == nil {
			return engine.Saved{}, errors.New("no registry access")
		}
		task.Status("resolving")
		var err error
		if img, err = env.Registry.Resolve(ctx, ref, func(int64) {}); err != nil {
			return engine.Saved{}, err
		}
	}
	if img.Digest != m.Digest {
		return engine.Saved{}, fmt.Errorf("%s now names %s, not the saved %s", ref, shortDigest(img.Digest), shortDigest(m.Digest))
	}
	return engine.ReadSaved(ctx, img.Image, ref, img.Digest, s, thirdParty, changelogs, task.Status)
}

// digestPart matches the digest at the end of an image reference.
var digestPart = regexp.MustCompile(`@(sha256:[0-9a-f]{64})$`)

// refDigest returns the digest an image reference names, such as
// alpine@sha256:…, or "" for a reference by tag.
func refDigest(ref string) string {
	if m := digestPart.FindStringSubmatch(ref); m != nil {
		return m[1]
	}
	return ""
}

// archivedImage returns the saved inventory of the image with digest, under
// this scan's name, or nil when the archive does not hold it.
func archivedImage(env *Env, digest, name string) (*inventory.Manifest, error) {
	m, err := env.Archive.Image(digest)
	if m != nil {
		// The manifest keeps the name of the scan that saved it, such as
		// shop-frontend of the pattern */…; this scan's own name wins.
		m.Location = name
	}
	return m, err
}

// imageDigest returns the digest of the image ref names, as the archive keys
// it: from the reference when the archive holds that digest, or else from the
// registry, which reads the image's manifest and no layer.
func imageDigest(ctx context.Context, env *Env, ref string) (string, error) {
	if d := refDigest(ref); d != "" {
		if m, err := env.Archive.Image(d); err != nil || m != nil {
			return d, err
		}
	}
	img, err := env.Registry.Resolve(ctx, ref, func(int64) {})
	if err != nil {
		return "", err
	}
	return img.Digest, nil
}

// imageFiles turns an SBOM and its Go binaries into inventory files: the binaries
// become govulncheck extracts, which keep the symbols needed later.
func imageFiles(ctx context.Context, s *engine.SBOM, bins []engine.GoBinary, man *inventory.Manifest, task *display.Task) (map[string][]byte, error) {
	var sbom bytes.Buffer
	if err := s.Write(&sbom); err != nil {
		return nil, err
	}
	files := map[string][]byte{inventory.SBOMFile: sbom.Bytes()}
	cl := s.Changelogs()
	if cl == nil {
		cl = map[string][]string{}
	}
	data, err := json.Marshal(cl)
	if err != nil {
		return nil, err
	}
	files[inventory.ChangelogCVEsFile] = data
	if data, err = json.Marshal(s.ThirdParty()); err != nil {
		return nil, err
	}
	files[inventory.ThirdPartyFile] = data
	if len(bins) > 0 {
		task.Status("extracting Go binaries")
		man.Binaries = map[string]string{}
	}
	for _, b := range bins {
		var ex bytes.Buffer
		if err := govuln.Extract(ctx, b.File, &ex); err != nil {
			return nil, fmt.Errorf("extract %s: %w", b.Path, err)
		}
		name := inventory.ExtractDir + "/" + filepath.Base(b.File) + ".extract"
		files[name] = ex.Bytes()
		man.Binaries[name] = b.Path
	}
	return files, nil
}

// imageText summarises an image inventory for its display line.
func imageText(m *inventory.Manifest, stored bool) (string, []any) {
	if stored {
		return archivedText(m) + " · " + shortDigest(m.Digest), append([]any{"digest", m.Digest}, sbomFields(m, report.SBOMArchive)...)
	}
	var size int64
	for _, f := range m.Files {
		size += f.Size
	}
	bins := len(m.Extracts())
	distro := m.Distro.ID + " " + m.Distro.Version
	if m.Distro.ID == "" {
		distro = "no OS"
	}
	return fmt.Sprintf("SBOM taken now and saved · %s · %s · %s", strings.TrimSpace(distro), display.Plural(bins, "Go binaries"), shortDigest(m.Digest)),
		append([]any{"digest", m.Digest, "distro", strings.TrimSpace(m.Distro.ID + ":" + m.Distro.Version), "go_binaries", bins}, sbomFields(m, report.SBOMNew)...)
}

func shortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// scanImage scans one image from its registry and saves it by digest.
func scanImage(ctx context.Context, env *Env, d *Data, ref string) (*Outcome, error) {
	name := ImageName(ref)
	task := env.Display.Task(name, name)
	m, stored, err := fetchImage(ctx, env, ref, name, task)
	if err != nil {
		task.Fail(err, fixFor(err))
		return nil, err
	}
	text, fields := imageText(m, stored)
	task.Done(text, fields...)
	out := &Outcome{Saved: true, Unit: "images", Policy: env.Config.Policy()}
	if err := matchSaved(ctx, env, d, []*inventory.Manifest{m}, out); err != nil {
		return nil, err
	}
	out.Title = ref
	out.Details = []string{shortDigest(m.Digest)}
	return out, nil
}

func indexRow(m *inventory.Manifest, a *inventory.Archive) store.Inventory {
	distro := ""
	if m.Distro.ID != "" {
		distro = m.Distro.ID + ":" + m.Distro.Version
	}
	rel, err := filepath.Rel(a.Dir(), m.Dir)
	if err != nil {
		rel = m.Dir
	}
	return store.Inventory{ID: m.ID, Kind: m.Kind, Product: m.Product, Commit: m.Commit, Digest: m.Digest, Refs: m.Refs, Distro: distro, Path: rel, Created: m.Created}
}

// fixFor returns the fix an error carries, or for a missing image a hint.
func fixFor(err error) string {
	if errors.Is(err, registry.ErrNotFound) {
		return "check the image name and tag"
	}
	return fixOf(err)
}
