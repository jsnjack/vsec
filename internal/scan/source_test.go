package scan

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
)

// A source inventory without govulncheck's results would be saved for good
// without the GO ids only govulncheck finds, so any module it cannot check
// fails the scan with the module and the reason.
func TestSourceGovulnFails(t *testing.T) {
	root := t.TempDir()
	for _, m := range []string{"app", "tools"} {
		writeFile(t, filepath.Join(root, m, "go.mod"), "module example.com/"+m+"\n")
	}
	modules := []string{"/app", "/tools"}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name  string
		ctx   context.Context
		path  bool // whether the go command is on PATH
		want  []string
		fix   string
		cause error
	}{
		{"no go command", context.Background(), false, []string{"govulncheck cannot check 2 Go modules (/app, /tools): no go command"}, "install Go and put the go command on PATH", nil},
		{"modules govulncheck cannot check", context.Background(), true, []string{"govulncheck /app: ", "govulncheck /tools: ", "open vulnerability database"}, "", nil},
		{"a cancelled scan", cancelled, true, nil, "", context.Canceled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !c.path {
				t.Setenv("PATH", t.TempDir())
			}
			d := &Data{GoDB: t.TempDir()} // no database: every run fails
			task := display.New(io.Discard).Task("source", "Source")
			got, err := sourceGovuln(c.ctx, d, root, modules, task)
			if err == nil || got != nil {
				t.Fatalf("sourceGovuln = %v, %v; want an error and no findings", got, err)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q, want it to say %q", err, w)
				}
			}
			if f := datasync.FixOf(err); f != c.fix {
				t.Errorf("fix %q, want %q", f, c.fix)
			}
			if c.cause != nil && !errors.Is(err, c.cause) {
				t.Errorf("error %v, want %v", err, c.cause)
			}
		})
	}
}
