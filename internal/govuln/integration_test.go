package govuln

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/findings"
	"github.com/jsnjack/secscan/internal/inventory"
)

const helloSource = `package main

import (
	"fmt"
	"net/url"
)

func main() {
	u, err := url.Parse("http://example.com")
	fmt.Println(u, err)
}
`

// buildHello builds a small binary that links net/url but not net/smtp, with the
// local go command, and returns the module directory and the binary.
func buildHello(t *testing.T) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go command is not installed")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module example.com/hello\n\ngo 1.21\n",
		"main.go": helloSource,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "hello")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return dir, bin
}

// withGoVersion rewrites the Go version inside an extract, as a different
// toolchain would have written it.
func withGoVersion(t *testing.T, blob []byte, version string) []byte {
	t.Helper()
	lines := bytes.SplitN(blob, []byte("\n"), 2)
	body := bytes.Replace(lines[1], []byte(`"goVersion":"`), []byte(`"goVersion":"`+version+`","x":"`), 1)
	return append(append(lines[0], '\n'), body...)
}

func stdlibIDs(fs []findings.Finding) map[string]string {
	out := map[string]string{}
	for _, f := range fs {
		if f.Ecosystem == inventory.GoStdlib {
			out[f.ID] = f.Reachability
		}
	}
	return out
}

// TestScanWithTestDatabase runs govulncheck in-process against the tiny database
// in testdata: GO-2099-0001 hits net/url.Parse, which the binary calls;
// GO-2099-0002 hits net/smtp, which it does not link; GO-2099-0003 was fixed in
// Go 1.0.1. It needs no network.
func TestScanWithTestDatabase(t *testing.T) {
	moduleDir, bin := buildHello(t)
	var extract bytes.Buffer
	if err := Extract(context.Background(), bin, &extract); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	fedora := filepath.Join(t.TempDir(), "fedora.extract")
	if err := os.WriteFile(fedora, withGoVersion(t, extract.Bytes(), "go1.27.0-X:nodwarf5"), 0o644); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(t.TempDir(), "hello.extract")
	if err := os.WriteFile(plain, extract.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CVE-2099-0001": findings.ReachPresent,
		"CVE-2099-0002": findings.ReachNotPresent,
	}
	tests := []struct {
		name string
		path string
		want map[string]string
	}{
		{name: "binary", path: bin, want: want},
		{name: "extract", path: plain, want: want},
		{name: "extract with a Fedora Go version", path: fedora, want: want},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ScanBinary(context.Background(), "testdata/db", tt.path)
			if err != nil {
				t.Fatalf("ScanBinary: %v", err)
			}
			ids := stdlibIDs(got)
			for id, reach := range tt.want {
				if ids[id] != reach {
					t.Errorf("%s reachability = %q, want %q (all: %v)", id, ids[id], reach, ids)
				}
			}
			if _, ok := ids["CVE-2099-0003"]; ok {
				t.Errorf("CVE-2099-0003 reported, but it was fixed in go1.0.1")
			}
		})
	}
	t.Run("source", func(t *testing.T) {
		got, err := ScanSource(context.Background(), "testdata/db", moduleDir)
		if err != nil {
			t.Fatalf("ScanSource: %v", err)
		}
		ids := stdlibIDs(got)
		if ids["CVE-2099-0001"] != findings.ReachCalled {
			t.Errorf("CVE-2099-0001 reachability = %q, want called (all: %v)", ids["CVE-2099-0001"], ids)
		}
	})
}

// TestConcurrentScans runs several in-process scans at once; under -race it shows
// whether govulncheck shares state between calls.
func TestConcurrentScans(t *testing.T) {
	_, bin := buildHello(t)
	var wg sync.WaitGroup
	errs := make([]error, 6)
	counts := make([]int, 6)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := ScanBinary(context.Background(), "testdata/db", bin)
			errs[i], counts[i] = err, len(got)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("scan %d: %v", i, err)
		} else if counts[i] != counts[0] {
			t.Errorf("scan %d found %d, scan 0 found %d", i, counts[i], counts[0])
		}
	}
}

// TestRealDatabase downloads the Go vulnerability database and checks that a
// standard library version with a vendor suffix, as Fedora's Go reports it, is
// still matched. Skipped with -short or without network access.
func TestRealDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("downloads the Go vulnerability database")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Head(DefaultBaseURL + "/index/db.json")
	if err != nil {
		t.Skipf("no network: %v", err)
	}
	closeBody(resp)
	_, bin := buildHello(t)
	dir := t.TempDir()
	m := NewMirror(dir, "")
	res, err := m.Sync(context.Background(), nopProgress{})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	t.Logf("database: %s, modified %s", res.Text, res.Version)
	db, err := CurrentDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	var extract bytes.Buffer
	if err := Extract(context.Background(), bin, &extract); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	// Go 1.27.0 has published standard library fixes (GO-2026-6599, fixed in 1.27.2).
	old := filepath.Join(t.TempDir(), "old.extract")
	if err := os.WriteFile(old, withGoVersion(t, extract.Bytes(), "go1.27.0-X:nodwarf5"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		path       string
		wantStdlib bool
	}{
		{name: "local toolchain", path: bin},
		{name: "Fedora-style go1.27.0-X:nodwarf5", path: old, wantStdlib: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ScanBinary(context.Background(), db, tt.path)
			if err != nil {
				t.Fatalf("ScanBinary: %v", err)
			}
			stdlib := 0
			for _, f := range got {
				if f.Ecosystem != inventory.GoStdlib {
					continue
				}
				stdlib++
				if f.Version != "go1.27.0" && tt.wantStdlib {
					t.Errorf("stdlib version %q, want go1.27.0", f.Version)
				}
				if f.FixState == findings.FixAvailable && !strings.HasPrefix(f.FixedIn, "go1.") {
					t.Errorf("fixed version %q is not a Go release name", f.FixedIn)
				}
			}
			t.Logf("%d findings, %d in the standard library", len(got), stdlib)
			if tt.wantStdlib && stdlib == 0 {
				t.Error("no standard library findings for go1.27.0")
			}
		})
	}
}
