// Package target decides what a scan target is: a directory, a file, an SBOM, a
// release tag, an image in a registry, or a local image Syft reads.
package target

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
)

// Kind is what a target is.
type Kind int

// Target kinds.
const (
	Directory Kind = iota + 1
	File           // one binary or lockfile
	SBOM           // an existing SBOM
	Release        // a release: product@version, or a tag of the repository around the current directory
	Image          // an image reference, fetched from its registry
	Local          // a local image or image archive, read by Syft (podman:, docker-archive:, …)
)

func (k Kind) String() string {
	switch k {
	case Directory:
		return "directory"
	case File:
		return "file"
	case SBOM:
		return "sbom"
	case Release:
		return "release"
	case Image:
		return "image"
	case Local:
		return "local image"
	default:
		return "unknown"
	}
}

// Target is a detected scan target.
type Target struct {
	Kind  Kind
	Input string // what to scan: an absolute path, a release's version, a reference, or a Syft input
	// Product names the product of a release given as product@version; "" for a
	// tag of the repository around the current directory.
	Product string
}

// localPrefixes are Syft's prefixes for images that do not come from a registry.
var localPrefixes = []string{"podman:", "docker:", "docker-archive:", "oci-archive:", "oci-dir:", "containerd:", "singularity:"}

// Lookup answers what Detect cannot tell from the input alone. A nil function
// answers no.
type Lookup struct {
	// IsTag reports whether tag is a tag of the git repository around the
	// current directory.
	IsTag func(ctx context.Context, tag string) (bool, error)
	// IsProduct reports whether name is a product secscan has settings for.
	IsProduct func(ctx context.Context, name string) bool
}

var productName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// SplitRelease splits product@version. ok is false when s has another form; a
// digest reference such as alpine@sha256:… is not a release, because a version
// has no colon.
func SplitRelease(s string) (product, version string, ok bool) {
	product, version, ok = strings.Cut(s, "@")
	if !ok || !productName.MatchString(product) || version == "" || strings.ContainsAny(version, ":@ \t") {
		return "", "", false
	}
	return product, version, true
}

// Detect decides what input is. An empty input is the current directory cwd.
// product@version is a release when the product is known; a bare name is a
// release when it is a tag of the repository around cwd.
func Detect(ctx context.Context, input, cwd string, look Lookup) (Target, error) {
	if input == "" {
		input = "."
	}
	if t, ok, err := prefixed(input, cwd); ok || err != nil {
		return t, err
	}
	path := input
	if !filepath.IsAbs(path) {
		path = filepath.Join(cwd, path)
	}
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return Target{Kind: Directory, Input: path}, nil
		}
		return fileTarget(path)
	}
	if strings.HasPrefix(input, "/") || strings.HasPrefix(input, ".") || strings.HasPrefix(input, "~") {
		return Target{}, fmt.Errorf("%s: no such file or directory", input)
	}
	product, version, isRelease := SplitRelease(input)
	if isRelease && look.IsProduct != nil && look.IsProduct(ctx, product) {
		return Target{Kind: Release, Input: version, Product: product}, nil
	}
	if look.IsTag != nil {
		ok, err := look.IsTag(ctx, input)
		if err != nil {
			return Target{}, fmt.Errorf("look up tag %s: %w", input, err)
		}
		if ok {
			return Target{Kind: Release, Input: input}, nil
		}
	}
	if isRelease {
		return Target{}, fmt.Errorf("%q: secscan has no settings for product %s; add a [products.%s] section with its remote to the user config", input, product, product)
	}
	if _, err := name.ParseReference(input); err == nil && looksLikeImage(input) {
		return Target{Kind: Image, Input: input}, nil
	}
	return Target{}, fmt.Errorf("%q is not a directory, file, product@version, tag in this repository or image reference", input)
}

// looksLikeImage refuses single words such as a mistyped tag; an image reference
// names a registry or repository path, a tag or a digest.
func looksLikeImage(s string) bool {
	return strings.ContainsAny(s, "/:@")
}

func prefixed(input, cwd string) (Target, bool, error) {
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(cwd, p)
	}
	for _, p := range localPrefixes {
		if strings.HasPrefix(input, p) {
			return Target{Kind: Local, Input: input}, true, nil
		}
	}
	switch {
	case strings.HasPrefix(input, "dir:"):
		return Target{Kind: Directory, Input: abs(strings.TrimPrefix(input, "dir:"))}, true, nil
	case strings.HasPrefix(input, "file:"):
		return Target{Kind: File, Input: abs(strings.TrimPrefix(input, "file:"))}, true, nil
	case strings.HasPrefix(input, "sbom:"):
		return Target{Kind: SBOM, Input: abs(strings.TrimPrefix(input, "sbom:"))}, true, nil
	case strings.HasPrefix(input, "registry:"):
		ref := strings.TrimPrefix(input, "registry:")
		if _, err := name.ParseReference(ref); err != nil {
			return Target{}, true, fmt.Errorf("parse image reference %q: %w", ref, err)
		}
		return Target{Kind: Image, Input: ref}, true, nil
	case strings.HasPrefix(input, "release:"):
		rest := strings.TrimPrefix(input, "release:")
		if product, version, ok := SplitRelease(rest); ok {
			return Target{Kind: Release, Input: version, Product: product}, true, nil
		}
		return Target{Kind: Release, Input: rest}, true, nil
	}
	return Target{}, false, nil
}

// fileTarget looks at a file's content: an SBOM, an image archive, or one file.
func fileTarget(path string) (Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return Target{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			traceErr("close target", err)
		}
	}()
	br := bufio.NewReaderSize(f, 1<<16)
	head, err := br.Peek(1 << 16)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return Target{}, fmt.Errorf("read %s: %w", path, err)
	}
	if looksLikeSBOM(head) {
		return Target{Kind: SBOM, Input: path}, nil
	}
	if kind := archiveKind(br, head); kind != "" {
		return Target{Kind: Local, Input: kind + ":" + path}, nil
	}
	return Target{Kind: File, Input: path}, nil
}

// looksLikeSBOM recognises Syft JSON, CycloneDX and SPDX by their markers; the
// engine decodes the file later.
func looksLikeSBOM(head []byte) bool {
	trimmed := bytes.TrimSpace(head)
	if len(trimmed) == 0 {
		return false
	}
	switch trimmed[0] {
	case '{':
		return bytes.Contains(head, []byte(`"bomFormat"`)) || bytes.Contains(head, []byte(`"spdxVersion"`)) ||
			(bytes.Contains(head, []byte(`"artifacts"`)) && bytes.Contains(head, []byte(`"descriptor"`)))
	case '<':
		return bytes.Contains(head, []byte("cyclonedx.org"))
	default:
		return bytes.HasPrefix(trimmed, []byte("SPDXVersion:"))
	}
}

// archiveKind returns docker-archive or oci-archive for an image tarball.
func archiveKind(r io.Reader, head []byte) string {
	if len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return ""
		}
		r = gz
	} else if len(head) < 262 || string(head[257:262]) != "ustar" {
		return ""
	}
	tr := tar.NewReader(r)
	for range 10000 {
		h, err := tr.Next()
		if err != nil {
			return ""
		}
		switch strings.TrimPrefix(h.Name, "./") {
		case "oci-layout":
			return "oci-archive"
		case "manifest.json":
			return "docker-archive"
		}
	}
	return ""
}
