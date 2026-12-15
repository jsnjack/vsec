package engine

import (
	"reflect"
	"testing"

	"github.com/jsnjack/vsec/internal/inventory"

	"github.com/anchore/syft/syft/artifact"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// A package names the installed packages that need it and the range they
// declare: without the optional extras nobody asked for, which Syft pairs as
// well, and without the dependents of another version in the same lockfile.
func TestNeeds(t *testing.T) {
	python := func(name, version string, requires ...string) syftpkg.Package {
		return syftpkg.Package{Name: name, Version: version, Type: syftpkg.PythonPkg, Metadata: syftpkg.PythonPackage{Name: name, Version: version, RequiresDist: requires}}
	}
	npm := func(name, version string, requires map[string]string) syftpkg.Package {
		return syftpkg.Package{Name: name, Version: version, Type: syftpkg.NpmPkg, Metadata: syftpkg.NpmPackageLockEntry{Dependencies: requires}}
	}
	pnpm := func(name, version string, requires map[string]string) syftpkg.Package {
		return syftpkg.Package{Name: name, Version: version, Type: syftpkg.NpmPkg, Metadata: syftpkg.PnpmLockEntry{Dependencies: requires}}
	}
	cases := []struct {
		name string
		pkg  syftpkg.Package
		by   []syftpkg.Package
		want []inventory.Need
	}{
		{"a range", python("soupsieve", "2.5"), []syftpkg.Package{python("beautifulsoup4", "4.12.3", "soupsieve>=1.6.1", "lxml; extra == 'lxml'")},
			[]inventory.Need{{Name: "beautifulsoup4", Version: "4.12.3", Requires: ">=1.6.1"}}},
		{"any version, and a name written otherwise", python("typing_extensions", "4.12"), []syftpkg.Package{python("a", "1", "Typing.Extensions")},
			[]inventory.Need{{Name: "a", Version: "1", Requires: "*"}}},
		{"an extra nobody asked for", python("httpx", "0.28.1"), []syftpkg.Package{python("typed", "1.2", "httpx; (python_version < '3.12.0') and extra == 'dev'")}, nil},
		{"an extra another package asks for", python("uvloop", "0.21"), []syftpkg.Package{python("uvicorn", "0.30", `uvloop>=0.14 ; extra == "standard"`), python("fastapi", "0.115", "uvicorn[standard]>=0.12")},
			[]inventory.Need{{Name: "uvicorn", Version: "0.30", Requires: ">=0.14"}}},
		{"an extra beside the plain requirement", python("slim", "1.4.0"), []syftpkg.Package{python("full", "1.4.0", "slim[client]==1.4.0", "slim[apps]>=3; extra == 'apps'")},
			[]inventory.Need{{Name: "full", Version: "1.4.0", Requires: "==1.4.0"}}},
		{"two ranges", python("core", "5.2"), []syftpkg.Package{python("app", "6.1", "core (>=5.2)", "core<6")},
			[]inventory.Need{{Name: "app", Version: "6.1", Requires: ">=5.2,<6"}}},
		{"only for some environments", python("tomli", "2.0"), []syftpkg.Package{python("black", "24", `tomli>=1.1.0; python_version < "3.11"`)},
			[]inventory.Need{{Name: "black", Version: "24", Requires: ">=1.1.0", Marker: `python_version < "3.11"`}}},
		{"a package that names itself", python("suite", "1.2"), []syftpkg.Package{python("suite", "1.1", "suite")}, nil},
		{"npm, another version's dependent left out", npm("glob", "11.0.0", nil), []syftpkg.Package{npm("rimraf", "6.0.0", map[string]string{"glob": "^11.0.0"}), npm("old", "1.0.0", map[string]string{"glob": "^7.1.0"})},
			[]inventory.Need{{Name: "rimraf", Version: "6.0.0", Requires: "^11.0.0"}}},
		{"pnpm, which records no range", pnpm("glob", "11.0.0", nil), []syftpkg.Package{pnpm("rimraf", "6.0.0", map[string]string{"glob": "11.0.0(peer@1)"}), pnpm("old", "1.0.0", map[string]string{"glob": "7.1.0"})},
			[]inventory.Need{{Name: "rimraf", Version: "6.0.0"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.pkg.SetID()
			s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: syftpkg.NewCollection(c.pkg)}}
			for _, by := range c.by {
				by.SetID()
				s.Artifacts.Packages.Add(by)
				s.Relationships = append(s.Relationships, artifact.Relationship{From: c.pkg, To: by, Type: artifact.DependencyOfRelationship})
			}
			if got := needsOf(s)[c.pkg.ID()]; !reflect.DeepEqual(got, c.want) {
				t.Errorf("needed by %+v, want %+v", got, c.want)
			}
		})
	}
}
