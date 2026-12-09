package findings

import (
	"reflect"
	"sort"
	"testing"

	"github.com/jsnjack/secscan/internal/inventory"
)

func TestMerge(t *testing.T) {
	curlGrype := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-1", Matchers: []string{MatcherGrype}, Severity: Medium}
	curlFedora := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-1", Matchers: []string{MatcherFedora}, Severity: High, FixState: FixAvailable, FixedIn: "8.18.0-9.fc44", Advisory: "FEDORA-2026-x"}
	notesOnly := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-2", Matchers: []string{MatcherFedora}}
	noSeverity := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-7", Matchers: []string{MatcherFedora}}
	noSeverityGrype := Finding{Ecosystem: inventory.RPM, Package: "curl", Version: "8.18.0-6.fc44", ID: "CVE-2026-7", Matchers: []string{MatcherGrype}, Severity: Critical, KEV: true, EPSS: 0.5}
	pipOwned := Finding{Ecosystem: inventory.Python, Package: "pip", Version: "25.0", ID: "CVE-2026-3", Matchers: []string{MatcherGrype}}
	netGrype := Finding{Ecosystem: inventory.Go, Package: "golang.org/x/net", Version: "v0.59.0", ID: "GHSA-aaaa", Aliases: []string{"CVE-2026-4"}, Matchers: []string{MatcherGrype}, Severity: High, Paths: []string{"/usr/bin/gateway"}}
	netGovuln := Finding{Ecosystem: inventory.Go, Package: "golang.org/x/net", Version: "v0.59.0", ID: "CVE-2026-4", Aliases: []string{"GO-2026-6603"}, Matchers: []string{MatcherGovulncheck}, Reachability: ReachNotPresent, FixState: FixAvailable, FixedIn: "v0.60.0"}
	testOnly := Finding{Ecosystem: inventory.Python, Package: "pytest", Version: "7.0", ID: "CVE-2026-5", Matchers: []string{MatcherGrype}, Paths: []string{"/requirements_test.txt"}}
	both := Finding{Ecosystem: inventory.Python, Package: "requests", Version: "2.19.0", ID: "CVE-2026-6", Matchers: []string{MatcherGrype}, Paths: []string{"/requirements_test.txt", "/requirements.txt"}}

	res := Merge(Input{
		Inventory:  "image:sha256:x",
		Location:   "worker",
		Packages:   []inventory.Package{{Ecosystem: inventory.Python, Name: "pip", Version: "25.0", OwnedByRPM: true}},
		Grype:      []Finding{curlGrype, pipOwned, netGrype, testOnly, both, noSeverityGrype},
		Fedora:     []Finding{curlFedora, notesOnly, noSeverity},
		Govuln:     []Finding{netGovuln},
		FedoraData: true,
		NotShipped: []string{"**/requirements_test.txt"},
	})

	t.Run("RPM-owned Python package dropped", func(t *testing.T) {
		if res.OwnedByRPM != 1 {
			t.Errorf("OwnedByRPM = %d", res.OwnedByRPM)
		}
		for _, f := range res.Findings {
			if f.Package == "pip" {
				t.Errorf("pip finding kept: %+v", f)
			}
		}
	})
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
