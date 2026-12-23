// Package govulntest lets tests run the go command and govulncheck without a
// network.
package govulntest

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

// IsolateGo points the go command at proxy (a GOPROXY value) and at an empty
// module cache, and keeps it on the local toolchain, so tests need no network.
func IsolateGo(t *testing.T, proxy string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go command is not installed")
	}
	t.Setenv("GOPROXY", proxy)
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOFLAGS", "-modcacherw") // lets t.TempDir remove the cache
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOWORK", "")
}

// LibProxy writes example.com/lib v1.0.0 and v1.1.0 to a directory laid out as
// a module proxy and returns its GOPROXY value and the go.sum lines of both.
// GO-2099-0004 in internal/govuln/testdata/db affects lib.Hello before v1.1.0.
func LibProxy(t *testing.T) (proxy, goSum string) {
	t.Helper()
	dir := t.TempDir()
	at := filepath.Join(dir, "example.com", "lib", "@v")
	const mod = "module example.com/lib\n\ngo 1.21\n"
	versions := []string{"v1.0.0", "v1.1.0"}
	for _, v := range versions {
		src := t.TempDir()
		write(t, filepath.Join(src, "go.mod"), mod)
		write(t, filepath.Join(src, "lib.go"), "package lib\n\nfunc Hello() {}\n")
		var zipped bytes.Buffer
		if err := modzip.CreateFromDir(&zipped, module.Version{Path: "example.com/lib", Version: v}, src); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(at, v+".info"), `{"Version":"`+v+`","Time":"2099-01-01T00:00:00Z"}`)
		write(t, filepath.Join(at, v+".mod"), mod)
		write(t, filepath.Join(at, v+".zip"), zipped.String())
		sum, err := dirhash.HashZip(filepath.Join(at, v+".zip"), dirhash.Hash1)
		if err != nil {
			t.Fatal(err)
		}
		modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(mod)), nil })
		if err != nil {
			t.Fatal(err)
		}
		goSum += "example.com/lib " + v + " " + sum + "\nexample.com/lib " + v + "/go.mod " + modSum + "\n"
	}
	write(t, filepath.Join(at, "list"), strings.Join(versions, "\n")+"\n")
	return "file://" + filepath.ToSlash(dir), goSum
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}
