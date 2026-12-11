package diagnostics

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --trace writes to vsec/vsec.log in the user's cache directory, which no
// other user shares, and empties it at start.
func TestTraceLogIsPerUser(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	path, err := TracePath()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(cache, "vsec", "vsec.log"); path != want {
		t.Errorf("TracePath = %s, want %s", path, want)
	}
	for _, run := range []string{"first run", "second run"} {
		logger, closer, err := Setup(false, true, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		logger.Log(context.Background(), TraceLevel, run)
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); !strings.Contains(got, "second run") || strings.Contains(got, "first run") {
		t.Errorf("trace log %q, want the second run only", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("trace log mode %v, want 0600", perm)
	}
}
