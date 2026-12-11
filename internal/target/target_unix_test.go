//go:build unix

package target

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A pipe, such as <(syft …), is refused: Detect reads its start to tell its
// kind, and the scan would read the rest only.
func TestDetectRefusesPipes(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "sbom.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Detect("sbom.json", dir)
	if err == nil || !strings.Contains(err.Error(), "not a regular file or directory") {
		t.Errorf("Detect(a pipe) = %+v, %v; want it refused", got, err)
	}
}
