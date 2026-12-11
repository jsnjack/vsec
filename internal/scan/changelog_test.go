package scan

import (
	"context"
	"reflect"
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// The CVE ids an RPM's changelog names are saved with the inventory and count
// as fixed in that RPM's language packages at every rescan: Fedora named
// pillow's CVE-2026-112403 patch only in the changelog of 12.3.0-6.
func TestChangelogFixes(t *testing.T) {
	ctx := context.Background()
	env := testEnv(t)
	files := map[string][]byte{
		inventory.SBOMFile: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` +
			`{"type":"library","bom-ref":"a","name":"pillow","version":"12.3.0","purl":"pkg:pypi/pillow@12.3.0"}]}`),
		inventory.ChangelogFile: []byte(`{"python3-pillow":["CVE-2026-112403"]}`),
	}
	m, err := env.Archive.SaveImage(ctx, inventory.Manifest{Digest: "sha256:aa", Location: "web"}, files)
	if err != nil {
		t.Fatal(err)
	}
	u, err := unitFromManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{"python3-pillow": {"CVE-2026-112403"}}; !reflect.DeepEqual(u.Changelogs, want) {
		t.Fatalf("Changelogs = %v, want %v", u.Changelogs, want)
	}
	const path = "/usr/lib/python3.15/site-packages/pillow-12.3.0.dist-info/METADATA"
	pillow := func(id string) findings.Finding {
		return findings.Finding{Ecosystem: inventory.Python, Package: "pillow", Version: "12.3.0", ID: id, Matchers: []string{findings.MatcherGrype}, Paths: []string{path}}
	}
	res := findings.Merge(findings.Input{
		Packages:    []inventory.Package{{Ecosystem: inventory.Python, Name: "pillow", Version: "12.3.0", RPM: "python3-pillow", Paths: []string{path}}},
		Grype:       []findings.Finding{pillow("CVE-2026-112403"), pillow("CVE-2026-96639")},
		FedoraFixed: changelogFixes(u.Changelogs),
		FedoraData:  true,
	})
	var ids []string
	for _, f := range res.Findings {
		ids = append(ids, f.ID)
	}
	if want := []string{"CVE-2026-96639"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("findings %v, want %v: the changelog names the other as fixed", ids, want)
	}
}
