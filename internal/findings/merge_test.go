package findings

import (
	"reflect"
	"sort"
	"testing"

	"github.com/jsnjack/vsec/internal/inventory"
)

func TestMerge(t *testing.T) {
	curlGrype := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-1", Matchers: []string{MatcherGrype}, Severity: Medium}
	curlFedora := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-1", Matchers: []string{MatcherFedora}, Severity: High, FixState: FixAvailable, FixedIn: "8.18.0-9.fc44", Advisory: "FEDORA-2026-x"}
	notesOnly := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-2", Matchers: []string{MatcherFedora}}
	noSeverity := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-7", Matchers: []string{MatcherFedora}}
	noSeverityGrype := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-7", Matchers: []string{MatcherGrype}, Severity: Critical, KEV: true, EPSS: 0.5}
	pipOwned := Finding{Ecosystem: inventory.Python, Package: "pip", Version: "25.0", ID: "CVE-2026-3", Matchers: []string{MatcherGrype}, Paths: []string{"/usr/lib/python3.14/site-packages/pip-25.0.dist-info/METADATA"}}
	pipVenv := Finding{Ecosystem: inventory.Python, Package: "pip", Version: "25.0", ID: "CVE-2026-3", Matchers: []string{MatcherGrype}, Paths: []string{"/venv/lib/python3.14/site-packages/pip-25.0.dist-info/METADATA"}}
	netGrype := Finding{Ecosystem: inventory.Go, Package: "golang.org/x/net", Version: "v0.59.0", ID: "GHSA-aaaa", Aliases: []string{"CVE-2026-4"}, Matchers: []string{MatcherGrype}, Severity: High, Paths: []string{"/usr/bin/gateway"}}
	netGovuln := Finding{Ecosystem: inventory.Go, Package: "golang.org/x/net", Version: "v0.59.0", ID: "CVE-2026-4", Aliases: []string{"GO-2026-6603"}, Matchers: []string{MatcherGovulncheck}, Reachability: ReachNotPresent, FixState: FixAvailable, FixedIn: "v0.60.0"}
	testOnly := Finding{Ecosystem: inventory.Python, Package: "pytest", Version: "7.0", ID: "CVE-2026-5", Matchers: []string{MatcherGrype}, Paths: []string{"/requirements_test.txt"}}
	both := Finding{Ecosystem: inventory.Python, Package: "requests", Version: "2.19.0", ID: "CVE-2026-6", Matchers: []string{MatcherGrype}, Paths: []string{"/requirements_test.txt", "/requirements.txt"}}

	res := Merge(Input{
		Inventory: "image:sha256:x",
		Location:  "worker",
		Packages: []inventory.Package{
			{Ecosystem: inventory.Python, Name: "pip", Version: "25.0", RPM: "python3-pip", Paths: []string{"/usr/lib/python3.14/site-packages/pip-25.0.dist-info/METADATA"}},
			{Ecosystem: inventory.Python, Name: "pip", Version: "25.0", Paths: []string{"/venv/lib/python3.14/site-packages/pip-25.0.dist-info/METADATA"}},
		},
		Grype:  []Finding{curlGrype, pipOwned, pipVenv, netGrype, testOnly, both, noSeverityGrype},
		Fedora: []Finding{curlFedora, notesOnly, noSeverity},
		// Fedora's python3-pip has the fix as a patch of the same version.
		FedoraFixed: []Finding{{Ecosystem: inventory.RPM, Package: "python3-pip", Version: "25.0-3.fc44", ID: "CVE-2026-3", Matchers: []string{MatcherFedora}}},
		Govuln:      []Finding{netGovuln},
		FedoraData:  true,
		NotShipped:  []string{"**/requirements_test.txt"},
	})

	t.Run("RPM-owned Python package dropped", func(t *testing.T) {
		if res.OwnedByRPM != 1 {
			t.Errorf("OwnedByRPM = %d", res.OwnedByRPM)
		}
		var kept []string
		for _, f := range res.Findings {
			if f.Package == "pip" {
				kept = append(kept, f.Paths...)
			}
		}
		// The same pip version in a virtual environment is another copy that no
		// RPM owns, and was dropped with Fedora's when ownership went by name.
		if want := pipVenv.Paths; !reflect.DeepEqual(kept, want) {
			t.Errorf("pip findings kept at %v, want %v", kept, want)
		}
	})
	t.Run("ownership without paths goes by name", func(t *testing.T) {
		res := Merge(Input{
			Packages: []inventory.Package{{Ecosystem: inventory.Python, Name: "pip", Version: "25.0", RPM: "python3-pip"}},
			Grype:    []Finding{{Ecosystem: inventory.Python, Package: "pip", Version: "25.0", ID: "CVE-2026-3", Matchers: []string{MatcherGrype}}},
		})
		if res.OwnedByRPM != 1 || len(res.Findings) != 0 {
			t.Errorf("OwnedByRPM = %d, findings %+v", res.OwnedByRPM, res.Findings)
		}
	})
	if got := res.Findings[0].RPM; got != "" {
		t.Errorf("RPM label on %s %s: %q", res.Findings[0].Package, res.Findings[0].ID, got)
	}
	t.Run("Grype RPM findings only cross-check", func(t *testing.T) {
		want := CrossCheck{Both: 2, FedoraOnly: 1}
		if res.CrossCheck != want {
			t.Errorf("CrossCheck = %+v, want %+v", res.CrossCheck, want)
		}
		wantMatchers := map[string][]string{
			"CVE-2026-1": {MatcherFedora, MatcherGrype},
			"CVE-2026-2": {MatcherFedora},
			"CVE-2026-7": {MatcherFedora, MatcherGrype},
		}
		n := 0
		for _, f := range res.Findings {
			if f.Package != "curl" {
				continue
			}
			n++
			got := append([]string(nil), f.Matchers...)
			sort.Strings(got)
			if !reflect.DeepEqual(got, wantMatchers[f.ID]) {
				t.Errorf("%s matchers = %v, want %v", f.ID, got, wantMatchers[f.ID])
			}
			switch f.ID {
			case "CVE-2026-1":
				if f.Severity != High || f.Advisory != "FEDORA-2026-x" {
					t.Errorf("confirmed finding keeps Fedora's severity and advisory: %+v", f)
				}
			case "CVE-2026-7":
				if f.Severity != Critical || !f.KEV || f.EPSS != 0.5 {
					t.Errorf("finding without Fedora severity takes Grype's severity, KEV and EPSS: %+v", f)
				}
			}
		}
		if n != 3 {
			t.Errorf("%d curl findings, want 3", n)
		}
	})
	t.Run("Go findings merged through aliases", func(t *testing.T) {
		var got *Finding
		for i := range res.Findings {
			if res.Findings[i].Package == "golang.org/x/net" {
				if got != nil {
					t.Fatal("two x/net findings")
				}
				got = &res.Findings[i]
			}
		}
		if got == nil {
			t.Fatal("no x/net finding")
		}
		if got.ID != "CVE-2026-4" || !reflect.DeepEqual(got.Aliases, []string{"GHSA-aaaa", "GO-2026-6603"}) {
			t.Errorf("ids = %s %v", got.ID, got.Aliases)
		}
		if got.Reachability != ReachNotPresent || got.FixedIn != "v0.60.0" || got.Severity != High {
			t.Errorf("merged = %+v", *got)
		}
		if got.Open() {
			t.Error("not-present finding counts as open")
		}
	})
	t.Run("shipped labels", func(t *testing.T) {
		for _, f := range res.Findings {
			switch f.Package {
			case "pytest":
				if f.Shipped {
					t.Error("test requirement marked shipped")
				}
			case "requests":
				if !f.Shipped {
					t.Error("package in runtime requirements marked not shipped")
				}
			}
			if f.Inventory != "image:sha256:x" || f.Location != "worker" {
				t.Errorf("inventory/location not set: %+v", f)
			}
		}
	})
}

func TestMergeTestOnly(t *testing.T) {
	grype := []Finding{
		{Ecosystem: inventory.Go, Package: "github.com/stretchr/testify", Version: "v1.8.4", ID: "CVE-2026-1", Paths: []string{"/app/go.mod"}},
		{Ecosystem: inventory.Go, Package: "github.com/stretchr/testify", Version: "v1.8.4", ID: "CVE-2026-2", Paths: []string{"/app/go.mod", "/tools/go.mod"}},
		{Ecosystem: inventory.Go, Package: "golang.org/x/net", Version: "v0.59.0", ID: "CVE-2026-3", Paths: []string{"/app/go.mod"}},
		{Ecosystem: inventory.NPM, Package: "glob", Version: "13.0.6", ID: "CVE-2026-4", Paths: []string{"/package-lock.json"}},
		{Ecosystem: inventory.NPM, Package: "glob", Version: "13.0.6", ID: "CVE-2026-5", Paths: []string{"/package-lock.json", "/web/package-lock.json"}},
	}
	res := Merge(Input{Location: "source", Grype: grype, TestOnly: []inventory.ModuleRef{
		{File: "/app/go.mod", Ecosystem: inventory.Go, Module: "github.com/stretchr/testify", Version: "v1.8.4"},
		{File: "/package-lock.json", Ecosystem: inventory.NPM, Module: "glob", Version: "13.0.6"},
	}})
	want := map[string]bool{"CVE-2026-1": false, "CVE-2026-2": true, "CVE-2026-3": true, "CVE-2026-4": false, "CVE-2026-5": true}
	for _, f := range res.Findings {
		if f.Shipped != want[f.ID] {
			t.Errorf("%s in %v: shipped %v, want %v", f.ID, f.Paths, f.Shipped, want[f.ID])
		}
	}
}

func TestMergeWithoutFedoraData(t *testing.T) {
	f := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "1-1", ID: "CVE-2026-1", Matchers: []string{MatcherGrype}}
	res := Merge(Input{Grype: []Finding{f}})
	if len(res.Findings) != 1 || res.CrossCheck != (CrossCheck{}) {
		t.Errorf("without Fedora data Grype's RPM findings must be kept: %+v", res)
	}
}

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{"Critical": Critical, "urgent": Critical, "important": High, "Moderate": Medium, "low": Low, "None": Negligible, "": Unknown, "weird": Unknown}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			if got := ParseSeverity(in); got != want {
				t.Errorf("ParseSeverity(%q) = %v, want %v", in, got, want)
			}
		})
	}
}

func TestMergeGoReport(t *testing.T) {
	ar := func(f Finding) Finding {
		f.Ecosystem, f.Package, f.Version = inventory.Go, "github.com/blakesmith/ar", "v0.0.0-20190502131153-809d4375e1fb"
		return f
	}
	ghsa := ar(Finding{ID: "GHSA-8r27-mm5g-38ww", GoReport: 6905, Matchers: []string{MatcherGrype}, Severity: High, FixState: FixNone,
		Details: Details{CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}})
	goID := ar(Finding{ID: "GO-2026-6905", Matchers: []string{MatcherGovulncheck}, Reachability: ReachCalled, FixState: FixNone})
	other := ar(Finding{ID: "GO-2026-7000", Matchers: []string{MatcherGovulncheck}, Reachability: ReachCalled})

	res := Merge(Input{Grype: []Finding{ghsa}, Govuln: []Finding{goID, other}})
	if len(res.Findings) != 2 {
		t.Fatalf("got %d findings, want the advisory merged with GO-2026-6905 and GO-2026-7000 apart: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.ID != "GO-2026-6905" || !reflect.DeepEqual(f.Aliases, []string{"GHSA-8r27-mm5g-38ww"}) {
		t.Errorf("ids = %s %v, want GO-2026-6905 with the advisory as alias", f.ID, f.Aliases)
	}
	if f.Severity != High || f.Reachability != ReachCalled || f.Details.CVSS == "" {
		t.Errorf("merged finding lost the advisory's severity or govulncheck's reachability: %+v", f)
	}
}

func TestGoReportOf(t *testing.T) {
	cases := map[string]int{
		"https://github.com/golang/vulndb/issues/6905":  6905,
		"https://github.com/golang/vulndb/issues/6905/": 6905,
		"https://github.com/blakesmith/ar/issues/16":    0,
		"https://github.com/golang/vulndb/pull/6905":    0,
	}
	for url, want := range cases {
		if got := GoReportOf([]string{url}); got != want {
			t.Errorf("GoReportOf(%s) = %d, want %d", url, got, want)
		}
	}
	for id, want := range map[string]int{"GO-2026-6905": 6905, "GO-2022-0969": 969, "GHSA-8r27-mm5g-38ww": 0, "GO-x": 0} {
		if got := goReportNumber(id); got != want {
			t.Errorf("goReportNumber(%s) = %d, want %d", id, got, want)
		}
	}
}

// Merging keeps the highest severity with whoever rated it.
func TestCombineSeverityFrom(t *testing.T) {
	cases := []struct {
		a, b Finding
		want Finding
	}{
		{Finding{Severity: Medium, SeverityFrom: "Debian"}, Finding{Severity: High, SeverityFrom: "GitHub"}, Finding{Severity: High, SeverityFrom: "GitHub"}},
		{Finding{Severity: High, SeverityFrom: "GitHub"}, Finding{Severity: Medium, SeverityFrom: "NVD"}, Finding{Severity: High, SeverityFrom: "GitHub"}},
		{Finding{Severity: High}, Finding{Severity: High, SeverityFrom: "NVD"}, Finding{Severity: High, SeverityFrom: "NVD"}},
	}
	for _, c := range cases {
		got := combine(c.a, c.b)
		if got.Severity != c.want.Severity || got.SeverityFrom != c.want.SeverityFrom {
			t.Errorf("combine(%s %q, %s %q) = %s %q, want %s %q", c.a.Severity, c.a.SeverityFrom, c.b.Severity, c.b.SeverityFrom,
				got.Severity, got.SeverityFrom, c.want.Severity, c.want.SeverityFrom)
		}
	}
}

// A package an RPM installs is reported from its language advisory unless
// Fedora's data names the vulnerability for that RPM. Fedora 44's nodejs22
// update named no CVE of the npm it bundles, and vsec reported none of 55.
// Grype's matches of the RPMs of an image vsec has Fedora data for are a
// cross-check, set aside with the rule that says so; without Fedora data
// they are the findings.
func TestMergeSetsAsideGrypeFedora(t *testing.T) {
	grype := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-17.fc44", ID: "CVE-2026-1", Matchers: []string{MatcherGrype}}
	for _, fedoraData := range []bool{true, false} {
		res := Merge(Input{Packages: []inventory.Package{{Ecosystem: inventory.RPM, Name: "curl", Version: "8.18.0-17.fc44"}}, Grype: []Finding{grype}, FedoraData: fedoraData})
		if fedoraData && (len(res.Findings) != 0 || len(res.SetAside) != 1 || res.SetAside[0].Reason != AsideGrypeFedora) {
			t.Errorf("with Fedora data: findings %+v, set aside %+v", res.Findings, res.SetAside)
		}
		if !fedoraData && (len(res.Findings) != 1 || len(res.SetAside) != 0) {
			t.Errorf("without Fedora data: findings %+v, set aside %+v", res.Findings, res.SetAside)
		}
	}
}

func TestMergeRPMInstalledPackage(t *testing.T) {
	const tarPath = "/usr/lib/node_modules_22/npm/node_modules/tar/package.json"
	tar := func(id string, aliases ...string) Finding {
		return Finding{Ecosystem: inventory.NPM, Package: "tar", Version: "7.5.11", ID: id, Aliases: aliases, Matchers: []string{MatcherGrype}, Paths: []string{tarPath}}
	}
	pkgs := []inventory.Package{
		{Ecosystem: inventory.RPM, Name: "nodejs22-npm", Version: "10.9.8-1.22.23.1.2.fc44"},
		{Ecosystem: inventory.NPM, Name: "tar", Version: "7.5.11", RPM: "nodejs22-npm", Paths: []string{tarPath}},
	}
	fedora := func(id string) Finding {
		return Finding{Ecosystem: inventory.RPM, Package: "nodejs22-npm", Version: "10.9.8-1.22.23.1.2.fc44", ID: id, Matchers: []string{MatcherFedora}}
	}
	cases := []struct {
		name        string
		fedoraData  bool
		fedora      []Finding // open on the RPM
		fedoraFixed []Finding // fixed in the installed RPM
		kept        bool
	}{
		{"Fedora names nothing: reported, labelled with the RPM", true, nil, nil, true},
		{"Fedora names the id as open on the RPM: the RPM's finding covers it", true, []Finding{fedora("CVE-2026-59873")}, nil, false},
		{"Fedora names the id as fixed in the installed RPM: a backport", true, nil, []Finding{fedora("CVE-2026-59873")}, false},
		{"Fedora names an alias of it", true, []Finding{fedora("GHSA-23hp-3jrh-7fpw")}, nil, false},
		{"Fedora names the id for another RPM", true, []Finding{{Ecosystem: inventory.RPM, Package: "nodejs24-npm", ID: "CVE-2026-59873"}}, nil, true},
		{"no Fedora data for the release: dropped as before", false, nil, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := Merge(Input{Packages: pkgs, Grype: []Finding{tar("CVE-2026-59873", "GHSA-23hp-3jrh-7fpw")}, Fedora: c.fedora, FedoraFixed: c.fedoraFixed, FedoraData: c.fedoraData})
			var got []Finding
			for _, f := range res.Findings {
				if f.Package == "tar" {
					got = append(got, f)
				}
			}
			if c.kept != (len(got) == 1) {
				t.Fatalf("tar findings %+v, want kept %v", got, c.kept)
			}
			if c.kept && got[0].RPM != "nodejs22-npm" {
				t.Errorf("RPM = %q, want nodejs22-npm", got[0].RPM)
			}
			if !c.kept && res.OwnedByRPM != 1 {
				t.Errorf("OwnedByRPM = %d, want 1", res.OwnedByRPM)
			}
			// vsec explain says which rule kept it out.
			want := 0
			if !c.kept {
				want = 1
			}
			if len(res.SetAside) != want || (want == 1 && (res.SetAside[0].Package != "tar" || res.SetAside[0].Reason != asideOwnedByRPM("nodejs22-npm", c.fedoraData))) {
				t.Errorf("set aside %+v, want %d for tar with the RPM's rule", res.SetAside, want)
			}
		})
	}
	t.Run("a copy outside the RPM takes the label off", func(t *testing.T) {
		const other = "/app/node_modules/tar/package.json"
		res := Merge(Input{
			Packages:   append(pkgs, inventory.Package{Ecosystem: inventory.NPM, Name: "tar", Version: "7.5.11", Paths: []string{other}}),
			Grype:      []Finding{tar("CVE-2026-59873"), {Ecosystem: inventory.NPM, Package: "tar", Version: "7.5.11", ID: "CVE-2026-59873", Matchers: []string{MatcherGrype}, Paths: []string{other}}},
			FedoraData: true,
		})
		if len(res.Findings) != 1 || res.Findings[0].RPM != "" || len(res.Findings[0].Paths) != 2 {
			t.Errorf("findings %+v, want one at both paths without an RPM", res.Findings)
		}
	})
}

// Software found inside a third-party RPM is no language package the RPM
// installs: no distribution's data names the RPM, so no rule for RPMs sets
// its findings aside, with Fedora data or without, and they keep the RPM.
func TestMergeThirdPartyRPM(t *testing.T) {
	nginx := Finding{Ecosystem: inventory.Binary, Package: "nginx", Version: "1.31.9", ID: "CVE-2026-132779", Matchers: []string{MatcherGrype},
		Paths: []string{"/usr/bin/nginx"}, RPM: "nginx-custom", ThirdPartyRPM: true}
	pkgs := []inventory.Package{{Ecosystem: inventory.RPM, Name: "nginx-custom", Version: "1.31.9-1.fc44"}}
	for _, fedoraData := range []bool{true, false} {
		res := Merge(Input{Packages: pkgs, ThirdParty: []Finding{nginx}, FedoraData: fedoraData})
		if len(res.Findings) != 1 || res.Findings[0].RPM != "nginx-custom" || !res.Findings[0].ThirdPartyRPM || len(res.SetAside) != 0 {
			t.Errorf("Fedora data %v: findings %+v, set aside %+v", fedoraData, res.Findings, res.SetAside)
		}
	}
}

// A language package a third-party RPM installs stays without Fedora data,
// as on another distribution: no finding of the RPM stands for it.
func TestMergeThirdPartyRPMPackage(t *testing.T) {
	const path = "/opt/app/node_modules/tar/package.json"
	pkgs := []inventory.Package{
		{Ecosystem: inventory.RPM, Name: "app", Version: "2.0-1"},
		{Ecosystem: inventory.NPM, Name: "tar", Version: "7.5.11", RPM: "app", Paths: []string{path}},
	}
	tar := Finding{Ecosystem: inventory.NPM, Package: "tar", Version: "7.5.11", ID: "CVE-2026-59873", Matchers: []string{MatcherGrype}, Paths: []string{path}}
	res := Merge(Input{Packages: pkgs, Grype: []Finding{tar}, ThirdPartyRPMs: map[string]bool{"app": true}})
	if len(res.Findings) != 1 || res.Findings[0].RPM != "app" || !res.Findings[0].ThirdPartyRPM || res.OwnedByRPM != 0 {
		t.Errorf("findings %+v, owned by RPM %d", res.Findings, res.OwnedByRPM)
	}
	res = Merge(Input{Packages: pkgs, Grype: []Finding{tar}})
	if len(res.Findings) != 0 || res.OwnedByRPM != 1 {
		t.Errorf("the distribution's RPM: findings %+v, want it dropped", res.Findings)
	}
}
