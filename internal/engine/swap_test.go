package engine

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	v6 "github.com/anchore/grype/grype/db/v6"

	"github.com/jsnjack/vsec/internal/engine/enginetest"
)

// TestSwapDuringScan: a scan that opened the database keeps reading it while
// another vsec installs newer ones, on every connection it opens.
func TestSwapDuringScan(t *testing.T) {
	root := t.TempDir()
	enginetest.WriteDB(t, root, enginetest.Vuln{ID: "GHSA-old", Ecosystem: "npm", Package: "a", Fixed: "2"})
	db, err := OpenDB(root)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLogged(db)
	for i := range 2 { // the second swap deletes the database the scan opened
		enginetest.WriteDB(t, filepath.Join(root, stagingDir), enginetest.Vuln{ID: fmt.Sprintf("GHSA-new%d", i), Ecosystem: "npm", Package: "a", Fixed: "3"})
		if err := activate(root); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				recs, err := db.reader.GetVulnerabilities(&v6.VulnerabilitySpecifier{Providers: []string{"github"}}, nil)
				if err != nil || len(recs) != 1 || recs[0].Name != "GHSA-old" {
					t.Errorf("after swap %d: got %v, %v; want GHSA-old", i, recs, err)
				}
			})
		}
		wg.Wait()
	}
}

// TestOpenDuringSwap: a scan that starts while another vsec installs a
// database opens the old or the new one.
func TestOpenDuringSwap(t *testing.T) {
	root := t.TempDir()
	vuln := enginetest.Vuln{ID: "GHSA-1", Ecosystem: "npm", Package: "a", Fixed: "2"}
	enginetest.WriteDB(t, root, vuln)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			db, err := OpenDB(root)
			if err != nil {
				t.Errorf("open: %v", err)
				continue
			}
			closeLogged(db)
		}
	}()
	for range 50 {
		enginetest.WriteDB(t, filepath.Join(root, stagingDir), vuln)
		if err := activate(root); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	<-done
}
