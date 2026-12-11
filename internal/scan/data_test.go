package scan

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// A Go binary govulncheck cannot check fails the inventory's match, so that
// nothing is recorded for it: recording the other findings would mark the
// binary's findings gone.
func TestScanGoFilesFails(t *testing.T) {
	dir := t.TempDir()
	notGo := filepath.Join(dir, "app")
	writeFile(t, notGo, "not a Go binary\n")
	d := &Data{GoDB: t.TempDir()}
	tests := []struct {
		name    string
		files   []goFile
		wantErr string // "" for no error
	}{
		{"no Go binaries", nil, ""},
		{"one it cannot check", []goFile{{File: notGo, Path: "/usr/bin/app"}}, "govulncheck /usr/bin/app"},
		{"several it cannot check", []goFile{{File: notGo, Path: "/usr/bin/app"}, {File: notGo, Path: "/usr/bin/tool"}}, "govulncheck failed on 2 of 2 Go binaries"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs, err := d.scanGoFiles(context.Background(), unit{Location: "web", GoFiles: tt.files})
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("error %v, want one naming %q", err, tt.wantErr)
			case len(fs) > 0:
				t.Errorf("findings %+v, want none", fs)
			}
		})
	}
}
