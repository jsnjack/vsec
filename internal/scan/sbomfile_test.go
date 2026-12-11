package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An SBOM file whose Syft run could not parse a lockfile lacks that file's
// packages, so scanning it fails before matching and names the file, as
// cataloguing the directory would.
func TestScanSBOMRefusesUnreadFiles(t *testing.T) {
	const doc = `{"artifacts":[],"artifactRelationships":[],
"files":[{"id":"f1","location":{"path":"/app/package-lock.json"},
"unknowns":["javascript-lock-cataloger: failed to parse package-lock.json file: unexpected EOF"]}],
"source":{"id":"s","name":"app","version":"","type":"directory","metadata":{"path":"/app"}},
"distro":{},"descriptor":{"name":"syft","version":"1.57.2"},
"schema":{"version":"16.1.13","url":"https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.13.json"}}`
	path := filepath.Join(t.TempDir(), "app.syft.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := scanSBOM(context.Background(), testEnv(t), &Data{}, path)
	if err == nil || !strings.Contains(err.Error(), "/app/package-lock.json") {
		t.Fatalf("scanSBOM error = %v, want one naming /app/package-lock.json", err)
	}
}
