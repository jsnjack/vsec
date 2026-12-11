package target

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tarWith returns a tarball of the files named, each followed by its
// content.
func tarWith(t *testing.T, nameContent ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i+1 < len(nameContent); i += 2 {
		content := []byte(nameContent[i+1])
		if err := tw.WriteHeader(&tar.Header{Name: nameContent[i], Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDetect(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{
		"sbom.json":        []byte(`{"artifacts":[],"descriptor":{"name":"syft"}}`),
		"bom.cdx.json":     []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`),
		"image.tar":        tarWith(t, "abc/layer.tar", "{}", "manifest.json", `[{"Config":"abc.json","RepoTags":["app:1"],"Layers":["abc/layer.tar"]}]`),
		"oci.tar":          tarWith(t, "oci-layout", `{"imageLayoutVersion":"1.0.0"}`, "index.json", "{}"),
		"site.tar":         tarWith(t, "index.html", "<html>", "manifest.json", `{"name":"shop","icons":[]}`),
		"list.tar":         tarWith(t, "manifest.json", `["index.html"]`),
		"requirements.txt": []byte("requests==2.19.0\n"),
		"v1.0/placeholder": []byte("x"),
	}
	for name, data := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	digest := "sha256:" + string(bytes.Repeat([]byte("a"), 64))
	cases := []struct {
		name, input string
		want        Target
		wantErr     string
	}{
		{"1: nothing is the current directory", "", Target{Kind: Directory, Input: dir}, ""},
		{"1: dot", ".", Target{Kind: Directory, Input: dir}, ""},
		{"2: podman", "podman:localhost/worker:dev", Target{Kind: Local, Input: "podman:localhost/worker:dev"}, ""},
		{"2: docker", "docker:worker", Target{Kind: Local, Input: "docker:worker"}, ""},
		{"3: a directory wins over a ref of the same name", "v1.0", Target{Kind: Directory, Input: filepath.Join(dir, "v1.0")}, ""},
		{"3: syft json", "sbom.json", Target{Kind: SBOM, Input: filepath.Join(dir, "sbom.json")}, ""},
		{"3: cyclonedx", "bom.cdx.json", Target{Kind: SBOM, Input: filepath.Join(dir, "bom.cdx.json")}, ""},
		{"3: docker archive", "image.tar", Target{Kind: Local, Input: "docker-archive:" + filepath.Join(dir, "image.tar")}, ""},
		{"3: oci archive", "oci.tar", Target{Kind: Local, Input: "oci-archive:" + filepath.Join(dir, "oci.tar")}, ""},
		{"3: a web bundle's manifest.json is no image's", "site.tar", Target{Kind: File, Input: filepath.Join(dir, "site.tar")}, ""},
		{"3: a list of files is no image manifest", "list.tar", Target{Kind: File, Input: filepath.Join(dir, "list.tar")}, ""},
		{"3: lockfile", "requirements.txt", Target{Kind: File, Input: filepath.Join(dir, "requirements.txt")}, ""},
		{"3: a missing path", "./build/app:1", Target{}, "no such file or directory"},
		{"3: a missing file in a directory that exists", "v1.0/app", Target{}, "no such file or directory; for an image of that name, give its registry, such as docker.io/v1.0/app"},
		{"3: a missing file named like an image in a directory that exists", "v1.0/app:1", Target{}, "no such file or directory"},
		{"4: host/path at a tag", "github.com/acme/shop@v1.4.2", Target{Kind: Repo, Input: "github.com/acme/shop@v1.4.2", Repo: "github.com/acme/shop", Ref: "v1.4.2"}, ""},
		{"4: a branch with a slash", "github.com/acme/shop@release/1.x", Target{Kind: Repo, Input: "github.com/acme/shop@release/1.x", Repo: "github.com/acme/shop", Ref: "release/1.x"}, ""},
		{"4: SSH address", "git@github.com:acme/shop.git@master", Target{Kind: Repo, Input: "git@github.com:acme/shop.git@master", Repo: "git@github.com:acme/shop.git", Ref: "master"}, ""},
		{"4: HTTPS URL at a commit", "https://github.com/acme/shop@86001d65202816530a116139b46a985c1f6fb42d", Target{Kind: Repo, Input: "https://github.com/acme/shop@86001d65202816530a116139b46a985c1f6fb42d", Repo: "https://github.com/acme/shop", Ref: "86001d65202816530a116139b46a985c1f6fb42d"}, ""},
		{"4: host:port is no port to git", "git.example.com:2222/acme/shop@v1.4.2", Target{}, "give the port in a URL: ssh://git@git.example.com:2222/acme/shop@v1.4.2"},
		{"4: user@host:port is no port to git", "deploy@git.example.com:2222/acme/shop.git@v1.4.2", Target{}, "give the port in a URL: ssh://deploy@git.example.com:2222/acme/shop.git@v1.4.2"},
		{"4: a port in an SSH URL", "ssh://git@git.example.com:2222/acme/shop.git@v1.4.2", Target{Kind: Repo, Input: "ssh://git@git.example.com:2222/acme/shop.git@v1.4.2", Repo: "ssh://git@git.example.com:2222/acme/shop.git", Ref: "v1.4.2"}, ""},
		{"4: a product name is no repository", "shop@v1.4.2", Target{}, "name the repository with its host, such as github.com/<org>/shop@v1.4.2"},
		{"4: a clone is never read", "~/workspace/shop@v1.4.2", Target{}, "never from a clone"},
		{"4: a digest is not a ref", "quay.io/fedora/fedora@" + digest, Target{Kind: Image, Input: "quay.io/fedora/fedora@" + digest}, ""},
		{"4: github.com without a ref", "github.com/acme/shop", Target{}, "add @REF, such as github.com/acme/shop@v1.4.2"},
		{"4: gitlab.com without a ref", "gitlab.com/acme/shop", Target{}, "add @REF"},
		{"4: bitbucket.org without a ref", "bitbucket.org/acme/shop", Target{}, "add @REF"},
		{"4: an HTTPS URL without a ref", "https://github.com/acme/shop", Target{}, "add @REF"},
		{"4: an SSH address without a ref", "git@github.com:acme/shop.git", Target{}, "add @REF"},
		{"6: GitLab's registry is no git host", "registry.gitlab.com/acme/shop:v1", Target{Kind: Image, Input: "registry.gitlab.com/acme/shop:v1"}, ""},
		{"5: every image with a tag", "images.example.com/project/*-production:v1.4.2", Target{Kind: Images, Input: "images.example.com/project/*-production:v1.4.2"}, ""},
		{"5: no registry", "project/*:v1", Target{}, "name the registry"},
		{"5: no tag", "images.example.com/project/*-production", Target{}, "give the tag, as in images.example.com/project/*-production:v1.4.2"},
		{"5: a registry port and no tag", "images.example.com:5000/project/*", Target{}, "give the tag"},
		{"5: * in the tag", "images.example.com/project/app:v*", Target{}, "give the tag in full"},
		{"6: image reference", "registry.example.com/x/worker:aaa2dfb", Target{Kind: Image, Input: "registry.example.com/x/worker:aaa2dfb"}, ""},
		{"6: Docker Hub image", "alpine:3.21", Target{Kind: Image, Input: "alpine:3.21"}, ""},
		{"6: Docker Hub image of an organisation", "bitnami/redis:7", Target{Kind: Image, Input: "bitnami/redis:7"}, ""},
		{"7: a tag alone", "v1.4.2", Target{}, "is not a path"},
		{"7: a bad reference", "Registry.Example.com/UPPER:x", Target{}, "is not a path"},
		{"removed prefix", "sbom:bom.cdx.json", Target{}, "prefix sbom: is no longer needed"},
		{"removed release prefix", "release:shop@v1", Target{}, "prefix release: is no longer needed"},
		{"a registry host named registry is no prefix", "registry:5000/app:v1", Target{Kind: Image, Input: "registry:5000/app:v1"}, ""},
		{"a registry host named docker is no prefix", "docker:5000/app:v1", Target{Kind: Image, Input: "docker:5000/app:v1"}, ""},
		{"a registry host named podman is no prefix", "podman:5000/app", Target{Kind: Image, Input: "podman:5000/app"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Detect(c.input, dir)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("Detect(%q) = %+v, %v; want error %q", c.input, got, err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("Detect(%q) = %+v, want %+v", c.input, got, c.want)
			}
		})
	}
}

// An image pattern names a registry, a repository with one * and a tag, and
// matches repositories by what * stands for.
func TestParsePattern(t *testing.T) {
	p, err := ParsePattern("r.example.com:5000/p/*-production:abcdef0")
	if err != nil {
		t.Fatal(err)
	}
	if p.Host != "r.example.com:5000" || p.Repo != "p/*-production" || p.Tag != "abcdef0" {
		t.Errorf("pattern %+v", p)
	}
	for repo, want := range map[string]string{"p/web-production": "web", "p/ui/web-production": "ui/web", "p/web-staging": "", "q/web-production": ""} {
		if got, ok := p.Match(repo); got != want || ok != (want != "") {
			t.Errorf("Match(%s) = %q, %v; want %q", repo, got, ok, want)
		}
	}
	for pattern, want := range map[string]string{
		"acme/*:v1":              "name the registry",
		"*.example.com/p/app:v1": "name the registry",
		"r.example.com/p/*":      "give the tag, as in r.example.com/p/*:v1.4.2",
		"r.example.com/*":        "give the tag",
		"r.example.com/p/*@sha256:" + strings.Repeat("a", 64): "a digest names one image",
		"r.example.com/p/app:*":                               "give the tag in full",
		"r.example.com/*/*-prod:v1":                           "write one * in the repository",
		"r.example.com/p/*:v 1":                               "parse image reference",
	} {
		if _, err := ParsePattern(pattern); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParsePattern(%s) = %v, want %q", pattern, err, want)
		}
	}
}

// The path / is the running system, however it is written; a directory below
// it stays a directory.
func TestDetectHost(t *testing.T) {
	cases := []struct {
		input, cwd string
		want       Target
	}{
		{"/", "/tmp", Target{Kind: Host, Input: "/"}},
		{"", "/", Target{Kind: Host, Input: "/"}},
		{".", "/", Target{Kind: Host, Input: "/"}},
		{"/usr/..", "/tmp", Target{Kind: Host, Input: "/"}},
		{"..", "/usr", Target{Kind: Host, Input: "/"}},
		{"/usr", "/tmp", Target{Kind: Directory, Input: "/usr"}},
	}
	for _, c := range cases {
		got, err := Detect(c.input, c.cwd)
		if err != nil || got != c.want {
			t.Errorf("Detect(%q) in %s = %+v, %v; want %+v", c.input, c.cwd, got, err, c.want)
		}
	}
}
