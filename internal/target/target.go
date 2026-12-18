// Package target decides what a scan target is: a directory, a file, an SBOM, a
// release tag, an image in a registry, or a local image Syft reads.
package target

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	Repo           // a git repository at a tag, branch or commit: REPO@REF
	Image          // an image reference, fetched from its registry
	Images         // every image matching a reference with * in its repository
	Local          // a local image or image archive, read by Syft (podman:, docker-archive:, …)
	Host           // the running system: the path /
)

func (k Kind) String() string {
	switch k {
	case Directory:
		return "directory"
	case File:
		return "file"
	case SBOM:
		return "sbom"
	case Repo:
		return "repository"
	case Image:
		return "image"
	case Images:
		return "images"
	case Local:
		return "local image"
	case Host:
		return "host"
	default:
		return "unknown"
	}
}

// Target is a detected scan target.
type Target struct {
	Kind  Kind
	Input string // what to scan: an absolute path, a reference, a Syft input, or REPO@REF as given
	Repo  string // a Repo target's address: github.com/org/repo, git@host:org/repo.git or a URL
	Ref   string // a Repo target's tag, branch or commit
	// From is the local clone a Repo target's commit is fetched from instead
	// of Repo, for the merge base of vsec diff --base, which that clone
	// holds. Detect never sets it: a typed target is fetched from its remote.
	From string
}

// localPrefixes name images that are in no registry and at no path: Podman's
// and Docker's storage, and an OCI layout directory.
var localPrefixes = []string{"podman:", "docker:", "oci-dir:"}

// removedPrefixes were needed while a target's kind was guessed; the rules
// of Detect need none of them.
var removedPrefixes = []string{"dir:", "file:", "sbom:", "registry:", "release:", "docker-archive:", "oci-archive:", "containerd:", "singularity:"}

// Forms lists what a target can be, for error messages.
const Forms = "a path (., ~/Downloads/sbom.json), a repository at a tag, branch or commit (github.com/org/repo@v1.4.2), " +
	"an image (registry.example.com/project/app:v1.4.2), every image with a tag ('registry.example.com/project/*:v1.4.2') " +
	"or a local image (podman:NAME, docker:NAME)"

// Detect decides what input is, by these rules in order, without config and
// without asking git or a registry:
//
//  1. nothing: the current directory cwd;
//  2. podman:NAME, docker:NAME, oci-dir:PATH: a local image;
//  3. a path that exists: a directory, or a file read by its content; the
//     path / is the running system;
//  4. REPO@REF, where REF has no colon: a git repository at a tag, branch or
//     commit (an image digest always has one: @sha256:…);
//  5. a reference with * in its repository: every matching image;
//  6. an image reference;
//  7. anything else: an error.
//
// A path that does not exist is an error, never an image, when it starts
// with /, . or ~, or when its first part exists, as dist for dist/app. So is
// a repository on a known git host without @REF.
func Detect(input, cwd string) (Target, error) {
	if input == "" || input == "." {
		return directory(cwd), nil
	}
	for _, p := range localPrefixes {
		if hasPrefix(input, p) {
			return Target{Kind: Local, Input: input}, nil
		}
	}
	for _, p := range removedPrefixes {
		if hasPrefix(input, p) {
			return Target{}, fmt.Errorf("%s: the prefix %s is no longer needed; give the path, repository or image as it is", input, p)
		}
	}
	path := input
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(cwd, path)
	}
	if info, err := os.Stat(path); err == nil {
		switch {
		case info.IsDir():
			return directory(path), nil
		case !info.Mode().IsRegular():
			// A pipe, such as <(syft …), loses what Detect reads of it before the scan does.
			return Target{}, fmt.Errorf("%s: not a regular file or directory; save it to a file and scan that", input)
		}
		return fileTarget(path)
	}
	looksLikePath := strings.HasPrefix(input, "/") || strings.HasPrefix(input, ".") || strings.HasPrefix(input, "~")
	if at := strings.LastIndex(input, "@"); at > 0 && !strings.ContainsAny(input[at+1:], ": \t") && input[at+1:] != "" {
		repo, ref := input[:at], input[at+1:]
		switch {
		case looksLikePath:
			return Target{}, fmt.Errorf("%s: vsec reads repositories from their remote, never from a clone; give its address, such as github.com/org/repo@%s", input, ref)
		case scpPort.MatchString(repo):
			m := scpPort.FindStringSubmatch(repo)
			return Target{}, fmt.Errorf("%s: git reads %s as part of the path, not as a port; give the port in a URL: ssh://%s@%s:%s/%s@%s",
				input, m[3], cmp.Or(m[1], "git"), m[2], m[3], m[4], ref)
		case !repoAddress(repo):
			return Target{}, fmt.Errorf("%s: name the repository with its host, such as github.com/<org>/%s@%s", input, repo, ref)
		}
		return Target{Kind: Repo, Input: input, Repo: repo, Ref: ref}, nil
	}
	if looksLikePath {
		return Target{}, fmt.Errorf("%s: no such file or directory", input)
	}
	if gitHost(input) {
		return Target{}, fmt.Errorf("%s: a repository is scanned at a tag, branch or commit; add @REF, such as %s@v1.4.2", input, input)
	}
	// A file the build did not produce, such as dist/app, would otherwise be
	// looked up as docker.io/dist/app, which anyone can publish.
	if first, _, ok := strings.Cut(input, "/"); ok {
		if _, err := os.Lstat(filepath.Join(cwd, first)); err == nil {
			return Target{}, fmt.Errorf("%s: no such file or directory; for an image of that name, give its registry, such as docker.io/%s", input, input)
		}
	}
	if strings.Contains(input, "*") {
		return wildcard(input)
	}
	if _, err := name.ParseReference(input); err == nil && strings.ContainsAny(input, "/:@") {
		return Target{Kind: Image, Input: input}, nil
	}
	return Target{}, fmt.Errorf("%q is not %s", input, Forms)
}

// portPath is a port and a path after a host's colon, as in registry:5000/app.
var portPath = regexp.MustCompile(`^[0-9]+/`)

// scpPort is a repository address written host:port/path, with or without
// user@. git reads it as SSH's scp form, the path port/path on host at port
// 22; only a URL names a port.
var scpPort = regexp.MustCompile(`^(?:([^@/:]+)@)?([^@/:]+):([0-9]+)/(.+)$`)

// hasPrefix reports whether input starts with prefix and is not a host and
// port of the same name: registry:5000/app:v1 is an image on the host
// registry, the name compose and GitLab CI give a registry service.
func hasPrefix(input, prefix string) bool {
	rest, ok := strings.CutPrefix(input, prefix)
	return ok && !portPath.MatchString(rest)
}

// directory is a directory target, or the host when the directory is /: a
// directory scan of / would read every file of the system as if it were a
// repository, including other people's clones.
func directory(path string) Target {
	if filepath.Clean(path) == "/" {
		return Target{Kind: Host, Input: "/"}
	}
	return Target{Kind: Directory, Input: path}
}

var productName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// SplitRelease splits product@version, the name --as and vsec report give a
// release. ok is false when s has another form; a version has no colon.
func SplitRelease(s string) (product, version string, ok bool) {
	product, version, ok = strings.Cut(s, "@")
	if !ok || !productName.MatchString(product) || version == "" || strings.ContainsAny(version, ":@ \t") {
		return "", "", false
	}
	return product, version, true
}

// repoAddress reports whether s names a git repository: a URL with a path,
// an SSH address such as git@github.com:org/repo.git, or host/path with a
// host that has a dot.
func repoAddress(s string) bool {
	if i := strings.Index(s, "://"); i > 0 {
		host, path, ok := strings.Cut(s[i+3:], "/")
		return ok && host != "" && path != ""
	}
	if user, rest, ok := strings.Cut(s, "@"); ok {
		host, path, ok := strings.Cut(rest, ":")
		return ok && user != "" && host != "" && path != "" && !strings.Contains(host, "/")
	}
	host, path, ok := strings.Cut(s, "/")
	return ok && path != "" && (strings.Contains(host, ".") || host == "localhost")
}

// gitHosts serve git repositories and no images.
var gitHosts = []string{"github.com", "gitlab.com", "bitbucket.org"}

// gitHost reports whether input names a repository on a known git host, as
// github.com/org/repo, https://github.com/org/repo or
// git@github.com:org/repo.git do: without @REF, it is no image either.
func gitHost(input string) bool {
	s := input
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if at := strings.Index(s, "@"); at >= 0 && at < strings.Index(s+"/", "/") {
		s = s[at+1:]
	}
	i := strings.IndexAny(s, "/:")
	return i > 0 && i < len(s)-1 && slices.Contains(gitHosts, strings.ToLower(s[:i]))
}

// wildcard checks a reference with * in its repository.
func wildcard(input string) (Target, error) {
	if _, err := ParsePattern(input); err != nil {
		return Target{}, err
	}
	return Target{Kind: Images, Input: input}, nil
}

// Pattern is an image pattern: a registry, a repository with one *, and a
// tag, as in registry.example.com/project/*-production:v1.4.2.
type Pattern struct {
	Host  string // registry.example.com
	Repo  string // the repository as written, project/*-production
	Tag   string // v1.4.2
	match *regexp.Regexp
}

// namePart is what * stands for: one or more path parts of a repository
// name.
const namePart = `([a-z0-9][a-z0-9._/-]*)`

// ParsePattern parses an image pattern. The registry and the tag are named
// in full, so vsec asks one registry for one tag; without a tag, a forgotten
// one would read whatever latest is.
func ParsePattern(input string) (Pattern, error) {
	host, rest, ok := strings.Cut(input, "/")
	if !ok || strings.Contains(host, "*") || !strings.ContainsAny(host, ".:") && host != "localhost" {
		return Pattern{}, fmt.Errorf("%s: name the registry before the *, such as registry.example.com/project/*:v1.4.2", input)
	}
	if strings.Contains(rest, "@") {
		return Pattern{}, fmt.Errorf("%s: a digest names one image; give the tag, as in project/*:v1.4.2", input)
	}
	i := strings.LastIndex(rest, ":")
	if i < 0 || i < strings.LastIndex(rest, "/") {
		return Pattern{}, fmt.Errorf("%s: give the tag, as in %s:v1.4.2", input, input)
	}
	repo, tag := rest[:i], rest[i+1:]
	if strings.Contains(tag, "*") {
		return Pattern{}, fmt.Errorf("%s: * stands for repository names only; give the tag in full", input)
	}
	before, after, ok := strings.Cut(repo, "*")
	if !ok || strings.Contains(after, "*") {
		return Pattern{}, fmt.Errorf("%s: write one * in the repository, as in project/*:v1.4.2", input)
	}
	if _, err := name.ParseReference(host + "/" + before + "x" + after + ":" + tag); err != nil {
		return Pattern{}, fmt.Errorf("parse image reference %q: %w", input, err)
	}
	return Pattern{
		Host:  host,
		Repo:  repo,
		Tag:   tag,
		match: regexp.MustCompile("^" + regexp.QuoteMeta(before) + namePart + regexp.QuoteMeta(after) + "$"),
	}, nil
}

// Match reports whether the repository repo, such as project/web-production,
// matches the pattern, and what * stands for in it: web.
func (p Pattern) Match(repo string) (string, bool) {
	m := p.match.FindStringSubmatch(repo)
	if m == nil {
		return "", false
	}
	return m[1], true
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
			if dockerManifest(tr) {
				return "docker-archive"
			}
		}
	}
	return ""
}

// dockerManifest reports whether r holds the manifest.json of docker image
// save: a list of images, each with its config. A web bundle has a
// manifest.json of another shape.
func dockerManifest(r io.Reader) bool {
	var images []struct{ Config string }
	if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&images); err != nil {
		return false
	}
	for _, img := range images {
		if img.Config == "" {
			return false
		}
	}
	return len(images) > 0
}
