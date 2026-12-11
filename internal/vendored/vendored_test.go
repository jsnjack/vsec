package vendored

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/config"
)

func TestCheck(t *testing.T) {
	entry := config.Vendored{Name: "pdfjs-dist", Ecosystem: "npm", Version: "6.4.299", Source: "containers/static/Containerfile", URLPattern: "mozilla/pdf.js/releases/download/v{version}/"}
	cases := []struct {
		name          string
		containerfile string
		entries       []config.Vendored
		wantErr       string
		wantWarning   string
	}{
		{"matching version", "RUN curl -L https://github.com/mozilla/pdf.js/releases/download/v6.4.299/pdfjs-6.4.299-dist.zip -o x\n", []config.Vendored{entry}, "", ""},
		{"stale entry fails", "RUN curl -L https://github.com/mozilla/pdf.js/releases/download/v6.5.1/pdfjs-6.5.1-dist.zip -o x\n", []config.Vendored{entry}, "downloads pdfjs-dist 6.5.1", ""},
		{"uncovered host warns", "RUN curl -L https://github.com/mozilla/pdf.js/releases/download/v6.4.299/x.zip && curl https://downloads.example.org/tool.tgz\n", []config.Vendored{entry}, "", "downloads.example.org"},
		{"missing source fails", "FROM x\n", []config.Vendored{{Name: "a", Ecosystem: "npm", Version: "1", Source: "nope/Containerfile"}}, "nope/Containerfile", ""},
		{"no entries checks nothing", "RUN curl https://anything.example.org/x\n", nil, "", ""},
		{"stale version in an ARG fails", "FROM fedora:44\nARG PDFJS=6.5.1\nRUN curl -L https://github.com/mozilla/pdf.js/releases/download/v${PDFJS}/pdfjs-${PDFJS}-dist.zip -o x\n",
			[]config.Vendored{entry}, "downloads pdfjs-dist 6.5.1", ""},
		{"matching version in an ARG", "FROM fedora:44\nARG PDFJS=\"6.4.299\"\nRUN curl -L https://github.com/mozilla/pdf.js/releases/download/v$PDFJS/pdfjs.zip -o x\n",
			[]config.Vendored{entry}, "", ""},
		{"a global ARG the stage declares again", "ARG PDFJS=6.5.1\nFROM fedora:44\nARG PDFJS\nRUN curl -L https://github.com/mozilla/pdf.js/releases/download/v${PDFJS}/x.zip\n",
			[]config.Vendored{entry}, "downloads pdfjs-dist 6.5.1", ""},
		{"stale version in an ENV fails", "FROM fedora:44\nENV PDFJS_VERSION=6.5.1\nRUN curl -L https://github.com/mozilla/pdf.js/releases/download/v${PDFJS_VERSION}/x.zip\n",
			[]config.Vendored{entry}, "downloads pdfjs-dist 6.5.1", ""},
		{"an ARG that holds the whole URL", "FROM fedora:44\nARG V=6.5.1\nARG URL=https://github.com/mozilla/pdf.js/releases/download/v${V}/x.zip\nRUN curl -L $URL -o x\n",
			[]config.Vendored{entry}, "downloads pdfjs-dist 6.5.1", ""},
		{"a version without a value fails", "FROM fedora:44\nARG PDFJS\nRUN curl -L https://github.com/mozilla/pdf.js/releases/download/v${PDFJS}/x.zip\n",
			[]config.Vendored{entry}, "whose version ${PDFJS} has no value", ""},
		{"a global ARG the stage does not declare has no value there", "ARG PDFJS=6.4.299\nFROM fedora:44\nRUN curl -L https://github.com/mozilla/pdf.js/releases/download/v${PDFJS}/x.zip\n",
			[]config.Vendored{entry}, "has no value", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "containers", "static", "Containerfile")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(c.containerfile), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := Check(root, []string{"containers/static/Containerfile", "README.md"}, c.entries)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			joined := strings.Join(res.Warnings, "\n")
			if c.wantWarning == "" && joined != "" {
				t.Errorf("unexpected warnings: %s", joined)
			}
			if c.wantWarning != "" && !strings.Contains(joined, c.wantWarning) {
				t.Errorf("warnings %q lack %q", joined, c.wantWarning)
			}
		})
	}
}

func TestPackages(t *testing.T) {
	got := Packages([]config.Vendored{{Name: "pdfjs-dist", Ecosystem: "npm", Version: "6.4.299", Source: "containers/static/Containerfile"}, {Name: "x", Ecosystem: "pypi", Version: "1"}})
	if len(got) != 2 || got[0].Paths[0] != "/containers/static/Containerfile" || got[1].Ecosystem != "python" {
		t.Errorf("Packages = %+v", got)
	}
}
