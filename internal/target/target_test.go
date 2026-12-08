package target

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func tarWith(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: 2}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("{}")); err != nil {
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
		"image.tar":        tarWith(t, "abc/layer.tar", "manifest.json"),
		"oci.tar":          tarWith(t, "oci-layout", "index.json"),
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
	tags := map[string]bool{"v1.4.2": true, "v1.0": true}
	isTag := func(_ context.Context, tag string) (bool, error) { return tags[tag], nil }
	cases := []struct {
		name, input string
		want        Target
		wantErr     bool
	}{
		{"nothing is the current directory", "", Target{Directory, dir}, false},
		{"dot", ".", Target{Directory, dir}, false},
		{"directory wins over a tag of the same name", "v1.0", Target{Directory, filepath.Join(dir, "v1.0")}, false},
		{"release prefix forces a tag", "release:v1.0", Target{Release, "v1.0"}, false},
		{"syft json", "sbom.json", Target{SBOM, filepath.Join(dir, "sbom.json")}, false},
		{"cyclonedx", "bom.cdx.json", Target{SBOM, filepath.Join(dir, "bom.cdx.json")}, false},
		{"docker archive", "image.tar", Target{Local, "docker-archive:" + filepath.Join(dir, "image.tar")}, false},
		{"oci archive", "oci.tar", Target{Local, "oci-archive:" + filepath.Join(dir, "oci.tar")}, false},
		{"lockfile", "requirements.txt", Target{File, filepath.Join(dir, "requirements.txt")}, false},
		{"tag", "v1.4.2", Target{Release, "v1.4.2"}, false},
		{"image reference", "registry.example.com/x/worker:aaa2dfb", Target{Image, "registry.example.com/x/worker:aaa2dfb"}, false},
		{"digest reference", "quay.io/fedora/fedora@sha256:" + string(bytes.Repeat([]byte("a"), 64)), Target{Image, "quay.io/fedora/fedora@sha256:" + string(bytes.Repeat([]byte("a"), 64))}, false},
		{"podman", "podman:localhost/worker:dev", Target{Local, "podman:localhost/worker:dev"}, false},
		{"registry prefix", "registry:alpine", Target{Image, "alpine"}, false},
		{"mistyped tag is not an image", "v1.4.3", Target{}, true},
		{"bad reference", "Registry.Example.com/UPPER:x", Target{}, true},
		{"missing absolute path is not an image", "/nonexistent/x", Target{}, true},
		{"missing relative path is not an image", "./build/app:1", Target{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Detect(context.Background(), c.input, dir, isTag)
			if c.wantErr {
				if err == nil {
					t.Fatalf("Detect(%q) = %+v, want error", c.input, got)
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
