package display

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a buffer the display goroutine and the test can share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func fixedClock() func() time.Time {
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	return func() time.Time { return at }
}

func TestPlainOutput(t *testing.T) {
	var out syncBuffer
	d := newDisplay(&out, false, false, func() int { return 100 }, fixedClock())
	d.Task("grype-db", "Grype database").Done("current", "built", "2026-12-08", "changed", false)
	d.Task("fedora-44", "Fedora 44").Fail(errors.New("503 from Bodhi"), "run vsec update again")
	d.Task("fedora-45", "Fedora 45").Fail(context.Canceled, "")
	d.Task("web", "web").Warn("not in the registry", "", "ref", "registry.example.com/web:1")
	d.Warn("Fedora 43: no data", "run vsec update")
	if err := d.Finish(Failed, "Update failed", "sources", 4, "failed", 1); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ok task=grype-db built=2026-12-08 changed=false duration=0.0s",
		`failed task=fedora-44 error="503 from Bodhi" fix="run vsec update again" duration=0.0s`,
		"cancelled task=fedora-45 duration=0.0s",
		`warning task=web msg="not in the registry" ref=registry.example.com/web:1 duration=0.0s`,
		`warning msg="Fedora 43: no data" fix="run vsec update"`,
		"result=failed sources=4 failed=1",
	}
	got := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("plain output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("plain output has escape codes: %q", out.String())
	}
}

func TestPlainProgress(t *testing.T) {
	var out syncBuffer
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	d := newDisplay(&out, false, false, func() int { return 100 }, clock)
	task := d.Task("fedora-44", "Fedora 44")
	task.Progress(12, 318, "pages")
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()
	d.mu.Lock()
	d.reportProgress()
	d.reportProgress() // a second call within the interval prints nothing
	d.mu.Unlock()
	task.Done("done")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(out.String(), "progress "), 1; got != want {
		t.Fatalf("%d progress lines, want %d:\n%s", got, want, out.String())
	}
	if !strings.Contains(out.String(), "progress task=fedora-44 done=12 total=318 unit=pages elapsed=31s") {
		t.Errorf("progress line:\n%s", out.String())
	}
}

func TestLiveFinishedLines(t *testing.T) {
	var out syncBuffer
	d := newDisplay(&out, true, false, func() int { return 100 }, fixedClock())
	d.Task("web", "web").Done("fedora 44 · 3 Go binaries")
	d.Task("api", "api").Fail(errors.New("401 unauthorized"), "run podman login registry.example.com")
	if err := d.Finish(OK, "Scanned"); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"✓ web", "fedora 44 · 3 Go binaries", "✗ api", "Fix: run podman login registry.example.com", "✓ Scanned"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("live output lacks %q:\n%s", w, out.String())
		}
	}
}

func TestLogfmt(t *testing.T) {
	tests := []struct {
		kv   []any
		want string
	}{
		{[]any{"a", 1, "b", "x y"}, `a=1 b="x y"`},
		{[]any{"empty", ""}, `empty=""`},
		{[]any{"q", `say "hi"`}, `q="say \"hi\""`},
		{[]any{"d", 1500 * time.Millisecond}, "d=1.5s"},
		{[]any{"dangling"}, ""},
	}
	for _, tt := range tests {
		if got := Logfmt(tt.kv...); got != tt.want {
			t.Errorf("Logfmt(%v) = %s, want %s", tt.kv, got, tt.want)
		}
	}
}

func TestCount(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 4812: "4,812", 1234567: "1,234,567", -1200: "-1,200"} {
		if got := Count(n); got != want {
			t.Errorf("Count(%d) = %s, want %s", n, got, want)
		}
	}
}

func TestPlural(t *testing.T) {
	tests := []struct {
		n    int
		word string
		want string
	}{
		{1, "images", "1 image"},
		{2, "images", "2 images"},
		{1, "inventories", "1 inventory"},
		{0, "inventories", "0 inventories"},
		{1, "Go binaries", "1 Go binary"},
		{1, "changed files", "1 changed file"},
		{4812, "packages", "4,812 packages"},
	}
	for _, tt := range tests {
		if got := Plural(tt.n, tt.word); got != tt.want {
			t.Errorf("Plural(%d, %q) = %q, want %q", tt.n, tt.word, got, tt.want)
		}
	}
}
