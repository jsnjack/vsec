package discover

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRequirements(t *testing.T) {
	cases := []struct {
		name         string
		text         string
		wantPinned   int
		wantUnpinned []string
	}{
		{"pins, hashes and markers", "django==5.2.1 \\\n    --hash=sha256:abc\nurllib3===2.6.0 ; python_version >= '3.9'\n", 2, nil},
		{"names only", "# tools\nrequests\npyyaml  # parser\n", 0, []string{"requests", "pyyaml"}},
		{"ranges and wildcards are not pins", "boto3>=1.26.0,<2.0.0\nflask==3.*\nclick~=8.1\n", 0, []string{"boto3", "flask", "click"}},
		{"options, includes, URLs and paths are left out", "-r base.txt\n-e .\n--index-url https://pypi.example/simple\n./local\npkg @ https://example/pkg.whl\nhttps://example/a.whl\n", 0, nil},
		{"extras and duplicates", "uvicorn[standard]==0.34.0\nUvicorn==0.34.0\n", 1, nil},
		{"extras after a space", "requests [security] == 2.31.0\n", 1, nil},
		{"a byte-order mark before the first line", "\ufeffdjango==5.2.1\nrequests\n", 1, []string{"requests"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pinned, unpinned := requirements([]byte(c.text))
			if pinned != c.wantPinned || !reflect.DeepEqual(unpinned, c.wantUnpinned) {
				t.Errorf("requirements = %d, %v; want %d, %v", pinned, unpinned, c.wantPinned, c.wantUnpinned)
			}
		})
	}
}

func TestContainerfileImages(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []Image
	}{
		{"qualified image with platform and stage", "ARG TARGETARCH\nFROM --platform=linux/amd64 quay.io/fedora/fedora-minimal:44 AS build\nRUN make\nFROM build\n",
			[]Image{{Ref: "quay.io/fedora/fedora-minimal:44"}}},
		{"argument defaults before the first FROM", "ARG BASE=docker.io/library/python\nARG TAG=\"3.12-slim\"\nFROM ${BASE}:$TAG\n",
			[]Image{{Ref: "docker.io/library/python:3.12-slim"}}},
		{"an argument without a default", "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n",
			[]Image{{Ref: "${BASE_IMAGE}", Skip: SkipUnresolved + " ${BASE_IMAGE}"}}},
		{"images built by other Containerfiles, scratch and image ids", "FROM app-base\nFROM scratch\nFROM sha256:0a1090bbcc7e\n",
			[]Image{{Ref: "app-base", Skip: SkipLocal}, {Ref: "sha256:0a1090bbcc7e", Skip: SkipLocal}}},
		{"Docker Hub names with a tag or digest", "from python:3.12-slim-trixie as py\nFROM golang:1.26@sha256:fd9a\nFROM centrifugo/centrifugo:v5\nFROM py\n",
			[]Image{{Ref: "python:3.12-slim-trixie"}, {Ref: "golang:1.26@sha256:fd9a"}, {Ref: "centrifugo/centrifugo:v5"}}},
		{"continued lines and comments", "# FROM ignored:1\nFROM \\\n  registry.fedoraproject.org/fedora:44\n",
			[]Image{{Ref: "registry.fedoraproject.org/fedora:44"}}},
		{"a ${VAR:-default} default", "FROM mcr.microsoft.com/playwright:v${PLAYWRIGHT_VERSION:-1.50.0}-noble\n",
			[]Image{{Ref: "mcr.microsoft.com/playwright:v1.50.0-noble"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := containerfileImages([]byte(c.text)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("containerfileImages = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestComposeImages(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []Image
	}{
		{"tagged images; a service that builds is left out", `services:
  db:
    image: docker.io/library/postgres:17
  web:
    build: .
    image: app-web:latest
  cache:
    image: valkey/valkey:${VALKEY_TAG:-8}
`, []Image{{Ref: "docker.io/library/postgres:17"}, {Ref: "valkey/valkey:8"}}},
		{"untagged images are pulled as Docker Hub's latest", `services:
  db:
    image: postgres
  cache:
    image: bitnami/redis
  queue:
    image: quay.io/acme/queue
`, []Image{{Ref: "docker.io/bitnami/redis:latest"}, {Ref: "docker.io/library/postgres:latest"}, {Ref: "quay.io/acme/queue:latest"}}},
		{"an image another service builds", `services:
  web:
    build: .
    image: app
  worker:
    image: app
  jobs:
    image: app:latest
`, []Image{{Ref: "app", Skip: SkipLocal}, {Ref: "app:latest", Skip: SkipLocal}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := composeImages([]byte(c.text)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("composeImages = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestFind(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"package.json":                 `{"dependencies": {"a": "^1"}}`,
		"package-lock.json":            `{}`,
		"web/package.json":             `{"dependencies": {"a": "^1"}, "devDependencies": {"b": "~2"}}`,
		"ui/package.json":              `{"name": "ui", "dependencies": {"vue": "^3"}}`,
		"ui/yarn.lock":                 "",
		"api/requirements_runtime.in":  "django\n",
		"api/requirements_runtime.txt": "django==5.2.1\n",
		"ci/check_requirements.txt":    "requests\n",
		"svc/pyproject.toml":           "[project]\ndependencies = [\"httpx\", \"rich>=13\"]\n",
		"py/pyproject.toml":            "[project]\ndependencies = [\"httpx\"]\n",
		"uv.lock":                      "",
		"tool/go.mod":                  "module x\n",
		"tool/go.sum":                  "",
		"app/build.gradle.kts":         "dependencies {\n    implementation(\"androidx.core:core-ktx:1.15.0\")\n}\n",
		"src/api/containerfiles.d/Containerfile.prod": "FROM quay.io/fedora/fedora-minimal:44\n",
		"docker-compose.yml":                          "services:\n  db:\n    image: postgres:17\n",
		"README.md":                                   "",
	}
	var paths []string
	for p, text := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	got := map[string]File{}
	for _, f := range Find(root, paths) {
		got[f.Path] = f
	}
	if _, ok := got["README.md"]; ok || len(got) != len(files)-1 {
		t.Errorf("found %d files, want every file but README.md: %v", len(got), got)
	}
	cases := []struct {
		path string
		want File
	}{
		{"package.json", File{Path: "package.json", Ecosystem: NPM, CoveredBy: "package-lock.json", Declared: -1}},
		{"web/package.json", File{Path: "web/package.json", Ecosystem: NPM, CoveredBy: "package-lock.json", Declared: -1}},
		{"ui/package.json", File{Path: "ui/package.json", Ecosystem: NPM, CoveredBy: "ui/yarn.lock", Declared: -1}},
		{"api/requirements_runtime.in", File{Path: "api/requirements_runtime.in", Ecosystem: Python, CoveredBy: "api/requirements_runtime.txt", Declared: 1, Unpinned: []string{"django"}}},
		{"api/requirements_runtime.txt", File{Path: "api/requirements_runtime.txt", Ecosystem: Python, Lockfile: true, Declared: 1}},
		{"ci/check_requirements.txt", File{Path: "ci/check_requirements.txt", Ecosystem: Python, Lockfile: true, Declared: 1, Unpinned: []string{"requests"}}},
		{"svc/pyproject.toml", File{Path: "svc/pyproject.toml", Ecosystem: Python, CoveredBy: "uv.lock", Declared: -1}},
		{"tool/go.sum", File{Path: "tool/go.sum", Ecosystem: Go, CoveredBy: "tool/go.mod", Declared: -1}},
		{"app/build.gradle.kts", File{Path: "app/build.gradle.kts", Ecosystem: Java, Declared: 1}},
		{"src/api/containerfiles.d/Containerfile.prod", File{Path: "src/api/containerfiles.d/Containerfile.prod", Ecosystem: Container, Declared: -1, Images: []Image{{Ref: "quay.io/fedora/fedora-minimal:44"}}}},
		{"docker-compose.yml", File{Path: "docker-compose.yml", Ecosystem: Container, Declared: -1, Images: []Image{{Ref: "postgres:17"}}}},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			if !reflect.DeepEqual(got[c.path], c.want) {
				t.Errorf("Find %s = %+v, want %+v", c.path, got[c.path], c.want)
			}
		})
	}
}

func TestIsContainerfile(t *testing.T) {
	for name, want := range map[string]bool{
		"Containerfile": true, "Dockerfile": true, "Containerfile.dev.base": true, "dockerfile.prod": true,
		"vrec-encoder.containerfile": true, "api.Dockerfile": true, "dockerfiles.md": false, "Containerfiles": false,
	} {
		if got := IsContainerfile(name); got != want {
			t.Errorf("IsContainerfile(%q) = %v, want %v", name, got, want)
		}
	}
}
