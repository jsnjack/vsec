package govuln

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Lookup finds an entry by its id or an alias and names each module with
// its ranges, the standard library with go versions.
func TestLookup(t *testing.T) {
	db := t.TempDir()
	files := map[string]string{
		"index/vulns.json": `[{"id":"GO-2026-1","aliases":["CVE-2026-1","GHSA-aaaa-bbbb-cccc"]},{"id":"GO-2026-2","aliases":["CVE-2026-2"]}]`,
		"ID/GO-2026-1.json": `{"id":"GO-2026-1","aliases":["CVE-2026-1","GHSA-aaaa-bbbb-cccc"],"affected":[
			{"package":{"name":"stdlib"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.26.9"},{"introduced":"1.27.0-0"},{"fixed":"1.27.2"}]}]},
			{"package":{"name":"golang.org/x/net"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.60.0"}]}]},
			{"package":{"name":"example.com/unfixed"},"ranges":[{"events":[{"introduced":"1.2.0"}]}]}]}`,
		"ID/GO-2026-2.json": `{"id":"GO-2026-2"}`,
	}
	for name, data := range files {
		path := filepath.Join(db, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"GO-2026-1", "GHSA-aaaa-bbbb-cccc"} {
		rs, err := Lookup(db, []string{id})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rs {
			got = append(got, fmt.Sprintf("%s %s %s | %s | %s", r.ID, r.Ecosystem, r.Package, r.Range, r.FixedIn))
		}
		want := []string{
			"GO-2026-1 go-stdlib stdlib | < go1.26.9 || >= go1.27.0-0, < go1.27.2 | go1.26.9, go1.27.2",
			"GO-2026-1 go golang.org/x/net | < v0.60.0 | v0.60.0",
			"GO-2026-1 go example.com/unfixed | >= v1.2.0 | ",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("lookup of %s:\n%q\nwant\n%q", id, got, want)
		}
	}
	if rs, err := Lookup(db, []string{"CVE-2026-404"}); len(rs) != 0 || err != nil {
		t.Errorf("an id the database lacks gives %+v, %v", rs, err)
	}
}
