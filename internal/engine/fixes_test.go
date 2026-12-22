package engine

import (
	"reflect"
	"testing"

	"github.com/jsnjack/vsec/internal/engine/enginetest"
)

// Fixes gives the fixed versions of every npm, Python and Go package, each
// package once, under vsec's names for the ecosystems.
func TestFixes(t *testing.T) {
	dir := t.TempDir()
	enginetest.WriteDB(t, dir,
		enginetest.Vuln{ID: "GHSA-1", Ecosystem: "npm", Package: "widget", Fixed: "3.0.0-alpha.0"},
		enginetest.Vuln{ID: "GHSA-2", Ecosystem: "npm", Package: "widget", Fixed: "3.2.0"},
		enginetest.Vuln{ID: "GHSA-3", Ecosystem: "go-module", Package: "example.com/mod", Fixed: "1.2.0-rc.1"},
		enginetest.Vuln{ID: "GHSA-4", Ecosystem: "gem", Package: "rack", Fixed: "3.0.0.beta1"})
	db, err := OpenDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	got := map[string][]string{}
	list, err := db.Fixes()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		got[f.Ecosystem+" "+f.Package] = f.Versions
	}
	want := map[string][]string{"npm widget": {"3.0.0-alpha.0", "3.2.0"}, "go example.com/mod": {"1.2.0-rc.1"}}
	if !reflect.DeepEqual(got, want) || len(list) != len(want) {
		t.Errorf("Fixes = %+v, want %v", list, want)
	}
}
