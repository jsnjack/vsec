// Package messages keeps every text vsec shows in one file that people can
// read, messages.golden, so that a change of wording shows up as sentences in
// a diff. Only tests import it. make messages writes the file again.
package messages

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// UpdateEnv makes Golden write the file instead of comparing with it. Run the
// packages one at a time then (go test -p 1): they share the file.
const UpdateEnv = "VSEC_UPDATE_MESSAGES"

// unclear are phrases that only make sense to who wrote vsec: a source of the
// data "lists" a vulnerability, it does not "name" it.
var unclear = regexp.MustCompile(`(?i)\bsomeone (names|ties)\b|\bnone (in stable )?fixes\b|\bnames (it|them|no|none)\b|\brecords? names?\b|\bdata (names|gives)\b|\bkept (it|them) out\b|\bwhere it does not count\b|\bAs a guide\b`)

// Unclear returns the first unclear phrase of text, or "".
func Unclear(text string) string {
	return unclear.FindString(text)
}

// Golden compares lines with the section of messages.golden called name, and
// fails on an unclear phrase in them.
func Golden(t *testing.T, name string, lines []string) {
	t.Helper()
	for _, l := range lines {
		if p := Unclear(l); p != "" {
			t.Errorf("unclear wording %q in %q: write it for a reader who does not know how vsec works", p, l)
		}
	}
	file := goldenFile(t)
	data, err := os.ReadFile(file) // #nosec G304 -- a fixed file of this package
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	sections, order := parse(string(data))
	want := strings.TrimRight(strings.Join(lines, "\n"), "\n")
	if os.Getenv(UpdateEnv) != "" {
		if _, ok := sections[name]; !ok {
			order = append(order, name)
		}
		sections[name] = want
		if err := os.WriteFile(file, []byte(format(sections, order)), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, ok := sections[name]
	if !ok {
		t.Fatalf("messages.golden has no section %q: run make messages and read what it adds", name)
	}
	if got != want {
		t.Errorf("the texts of %q changed: run make messages and read the diff of messages.golden\n%s", name, changed(got, want))
	}
}

const (
	intro = "Every text vsec shows, written by make messages. Read a change of this file as a\n" +
		"reader of vsec's output would. … stands for a value, %s and the like too.\n"
	heading = "=== "
	// Source is the section with every text of the source code, by file.
	Source = "Source"
)

func goldenFile(t *testing.T) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no path of this package's source")
	}
	return filepath.Join(filepath.Dir(self), "messages.golden")
}

func parse(data string) (sections map[string]string, order []string) {
	sections = map[string]string{}
	parts := strings.Split("\n"+data, "\n"+heading)
	for _, p := range parts[1:] {
		name, body, _ := strings.Cut(p, "\n")
		sections[name] = strings.Trim(body, "\n")
		order = append(order, name)
	}
	return sections, order
}

func format(sections map[string]string, order []string) string {
	var b strings.Builder
	b.WriteString(intro)
	// What is assembled from real data comes first, the loose texts last.
	slices.SortFunc(order, func(a, b string) int {
		return cmp.Or(cmp.Compare(btoi(a == Source), btoi(b == Source)), cmp.Compare(a, b))
	})
	for _, name := range order {
		fmt.Fprintf(&b, "\n%s%s\n\n%s\n", heading, name, sections[name])
	}
	return b.String()
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// changed lists the lines only one of two texts has.
func changed(from, to string) string {
	var b strings.Builder
	only := func(mark, a, other string) {
		has := map[string]bool{}
		for l := range strings.SplitSeq(other, "\n") {
			has[l] = true
		}
		for l := range strings.SplitSeq(a, "\n") {
			if !has[l] {
				b.WriteString(mark + l + "\n")
			}
		}
	}
	only("- ", from, to)
	only("+ ", to, from)
	return b.String()
}
