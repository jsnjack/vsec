package fedora

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

func storedUpdate(alias, typ, severity, pushed, notes string, builds []bodhiBuild, bugs ...bodhiBug) bodhiUpdate {
	return bodhiUpdate{Alias: alias, Type: typ, Severity: severity, Notes: notes, Title: builds[0].NVR, DatePushed: &pushed, Builds: builds, Bugs: bugs}
}

func rpmBuild(nvr string, epoch int) bodhiBuild {
	return bodhiBuild{NVR: nvr, Epoch: &epoch, Type: "rpm"}
}

func seedMatcher(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	f44 := []bodhiUpdate{
		storedUpdate("FEDORA-1", "security", "high", "2026-11-01 01:00:00", "",
			[]bodhiBuild{rpmBuild("curl-8.18.0-7.fc44", 0)}, secBug("CVE-2026-1000 curl: a")),
		storedUpdate("FEDORA-2", "security", "medium", "2026-11-10 01:00:00", "Also fixes CVE-2026-1000.",
			[]bodhiBuild{rpmBuild("curl-8.18.0-9.fc44", 0)}, secBug("CVE-2026-2000 curl: b")),
		storedUpdate("FEDORA-3", "security", "unspecified", "2026-11-12 01:00:00", "Fixes CVE-2026-4000",
			[]bodhiBuild{rpmBuild("openssl-3.5.4-2.fc44", 1), rpmBuild("libssh2-1.11.1-3.fc44", 0)}, secBug("CVE-2026-3000 openssl: x")),
		storedUpdate("FEDORA-4", "security", "low", "2026-11-13 01:00:00", "Security hardening.",
			[]bodhiBuild{rpmBuild("zlib-1.3.1-5.fc44", 0)}),
		storedUpdate("FEDORA-5", "security", "high", "2026-11-20 01:00:00", "",
			[]bodhiBuild{rpmBuild("openssl-3.5.4-4.fc44", 1)}, secBug("CVE-2026-3000 openssl: x")),
		storedUpdate("FEDORA-6", "security", "high", "2026-11-21 01:00:00", "",
			[]bodhiBuild{rpmBuild("perl-5.42.3-525.fc44", 4)}, secBug("CVE-2026-57432 perl: overflow")),
		storedUpdate("FEDORA-7", "security", "high", "2026-11-22 01:00:00", "",
			[]bodhiBuild{rpmBuild("nodejs22-22.13.0-1.fc44", 1)}, secBug("CVE-2026-6000 nodejs22: y")),
		// Bodhi gives epoch 0 for some builds of packages that have one.
		storedUpdate("FEDORA-8", "security", "high", "2026-11-01 01:00:00", "",
			[]bodhiBuild{rpmBuild("cups-2.4.18-1.fc44", 1)}, secBug("CVE-2026-8100 cups: a")),
		storedUpdate("FEDORA-9", "security", "high", "2026-11-23 01:00:00", "Fixes CVE-2026-8000 and CVE-2026-8100.",
			[]bodhiBuild{rpmBuild("cups-2.4.20-1.fc44", 0)}),
		storedUpdate("FEDORA-11", "security", "high", "2026-11-01 01:00:00", "",
			[]bodhiBuild{rpmBuild("vim-9.1.1-1.fc44", 2)}, secBug("CVE-2026-7100 vim: a")),
		storedUpdate("FEDORA-12", "security", "high", "2026-11-24 01:00:00", "",
			[]bodhiBuild{rpmBuild("vim-9.1.2-1.fc44", 0)}, secBug("CVE-2026-7200 vim: b")),
		storedUpdate("FEDORA-13", "security", "high", "2026-11-24 01:00:00", "",
			[]bodhiBuild{rpmBuild("bind-9.18.51-12.fc44", 0)}, secBug("CVE-2026-9100 bind: a")),
	}
	f45 := []bodhiUpdate{
		storedUpdate("FEDORA-45", "security", "high", "2026-11-20 01:00:00", "",
			[]bodhiBuild{rpmBuild("curl-8.19.0-1.fc45", 0)}, secBug("CVE-2026-9999 curl: c")),
		storedUpdate("FEDORA-46", "security", "high", "2026-11-20 01:00:00", "",
			[]bodhiBuild{rpmBuild("bind-9.18.50-1.fc45", 32)}, secBug("CVE-2026-9000 bind: b")),
	}
	for release, updates := range map[int][]bodhiUpdate{44: f44, 45: f45} {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		if _, err := storeUpdates(ctx, tx, release, updates); err != nil {
			t.Fatalf("store updates: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}
}

func pkg(name, version, srpm string, epoch *int) inventory.Package {
	return inventory.Package{Ecosystem: inventory.RPM, Name: name, Version: version, SourceRPM: srpm, Epoch: epoch, Paths: []string{"/var/lib/rpm/rpmdb.sqlite"}}
}

// describe reduces matches to "package version id fixed-in advisory severity [whole]".
func describe(ms []Match) []string {
	var out []string
	for _, m := range ms {
		s := fmt.Sprintf("%s %s %s %s %s %s", m.Package, m.Version, m.ID, m.FixedIn, m.Advisory, m.Severity)
		if m.WholeUpdate {
			s += " whole"
		}
		out = append(out, s)
	}
	return out
}

func TestMatcher(t *testing.T) {
	one, two, four, thirtyTwo := 1, 2, 4, 32
	cases := []struct {
		name      string
		pkgs      []inventory.Package
		wantMiss  []string
		wantFixed []string
	}{
		{
			name: "older build misses the later fix; the earliest fix of a CVE counts",
			pkgs: []inventory.Package{pkg("curl", "8.18.0-8.fc44", "curl-8.18.0-8.fc44.src.rpm", nil)},
			wantMiss: []string{
				"curl 8.18.0-8.fc44 CVE-2026-2000 8.18.0-9.fc44 FEDORA-2 Medium",
			},
			wantFixed: []string{
				"curl 8.18.0-8.fc44 CVE-2026-1000 8.18.0-7.fc44 FEDORA-1 High",
			},
		},
		{
			name: "every binary of a source package is reported",
			pkgs: []inventory.Package{
				pkg("curl", "8.18.0-9.fc44", "curl-8.18.0-9.fc44.src.rpm", nil),
				pkg("libcurl", "8.18.0-6.fc44", "curl-8.18.0-6.fc44.src.rpm", nil),
			},
			wantMiss: []string{
				"libcurl 8.18.0-6.fc44 CVE-2026-1000 8.18.0-7.fc44 FEDORA-1 High",
				"libcurl 8.18.0-6.fc44 CVE-2026-2000 8.18.0-9.fc44 FEDORA-2 Medium",
			},
			wantFixed: []string{
				"curl 8.18.0-9.fc44 CVE-2026-1000 8.18.0-7.fc44 FEDORA-1 High",
				"curl 8.18.0-9.fc44 CVE-2026-2000 8.18.0-9.fc44 FEDORA-2 Medium",
			},
		},
		{
			name: "epoch from the binary; multi-build attribution; severity from another update",
			pkgs: []inventory.Package{
				pkg("openssl-libs", "3.5.4-1.fc44", "openssl-3.5.4-1.fc44.src.rpm", &one),
				pkg("libssh2", "1.11.1-2.fc44", "libssh2-1.11.1-2.fc44.src.rpm", nil),
			},
			wantMiss: []string{
				"libssh2 1.11.1-2.fc44 CVE-2026-4000 1.11.1-3.fc44 FEDORA-3 Unknown whole",
				"openssl-libs 1:3.5.4-1.fc44 CVE-2026-3000 1:3.5.4-2.fc44 FEDORA-3 High",
				"openssl-libs 1:3.5.4-1.fc44 CVE-2026-4000 1:3.5.4-2.fc44 FEDORA-3 Unknown whole",
			},
		},
		{
			name: "a missing epoch is older than any epoch",
			pkgs: []inventory.Package{pkg("openssl-libs", "3.5.4-9.fc44", "openssl-3.5.4-9.fc44.src.rpm", nil)},
			wantMiss: []string{
				"openssl-libs 3.5.4-9.fc44 CVE-2026-3000 1:3.5.4-2.fc44 FEDORA-3 High",
				"openssl-libs 3.5.4-9.fc44 CVE-2026-4000 1:3.5.4-2.fc44 FEDORA-3 Unknown whole",
			},
		},
		{
			name: "a subpackage without an epoch takes its source package's",
			pkgs: []inventory.Package{
				pkg("perl-IO", "1.55-525.fc44", "perl-5.42.3-525.fc44.src.rpm", nil),
				pkg("perl-libs", "5.42.3-525.fc44", "perl-5.42.3-525.fc44.src.rpm", &four),
			},
			wantFixed: []string{
				"perl-IO 1.55-525.fc44 CVE-2026-57432 4:5.42.3-525.fc44 FEDORA-6 High",
				"perl-libs 4:5.42.3-525.fc44 CVE-2026-57432 4:5.42.3-525.fc44 FEDORA-6 High",
			},
		},
		{
			name:      "without a binary of the source's version, the epoch of Bodhi's build",
			pkgs:      []inventory.Package{pkg("perl-IO", "1.55-525.fc44", "perl-5.42.3-525.fc44.src.rpm", nil)},
			wantFixed: []string{"perl-IO 1.55-525.fc44 CVE-2026-57432 4:5.42.3-525.fc44 FEDORA-6 High"},
		},
		{
			name: "a subpackage with a higher epoch of its own is not taken as fixed",
			pkgs: []inventory.Package{
				pkg("nodejs22-npm", "10.9.2-1.22.12.0.1.fc44", "nodejs22-22.12.0-1.fc44.src.rpm", &two),
				pkg("nodejs22", "22.12.0-1.fc44", "nodejs22-22.12.0-1.fc44.src.rpm", &one),
			},
			wantMiss: []string{
				"nodejs22 1:22.12.0-1.fc44 CVE-2026-6000 1:22.13.0-1.fc44 FEDORA-7 High",
				"nodejs22-npm 2:10.9.2-1.22.12.0.1.fc44 CVE-2026-6000 1:22.13.0-1.fc44 FEDORA-7 High",
			},
		},
		{
			name:     "a subpackage alone takes the highest epoch Bodhi gives its source package",
			pkgs:     []inventory.Package{pkg("nodejs22-npm", "10.9.2-1.22.12.0.1.fc44", "nodejs22-22.12.0-1.fc44.src.rpm", &two)},
			wantMiss: []string{"nodejs22-npm 2:10.9.2-1.22.12.0.1.fc44 CVE-2026-6000 1:22.13.0-1.fc44 FEDORA-7 High"},
		},
		{
			name: "Bodhi's epoch 0 for a package with an epoch is unknown, and never the earliest fix",
			pkgs: []inventory.Package{pkg("cups-libs", "2.4.19-1.fc44", "cups-2.4.19-1.fc44.src.rpm", &one)},
			wantMiss: []string{
				"cups-libs 1:2.4.19-1.fc44 CVE-2026-8000 1:2.4.20-1.fc44 FEDORA-9 High",
			},
			wantFixed: []string{
				"cups-libs 1:2.4.19-1.fc44 CVE-2026-8100 1:2.4.18-1.fc44 FEDORA-8 High",
			},
		},
		{
			name: "an unknown epoch is not taken as the source package's",
			pkgs: []inventory.Package{pkg("vim-plugin", "1.0-1.fc44", "vim-9.1.2-1.fc44.src.rpm", nil)},
			wantFixed: []string{
				"vim-plugin 1.0-1.fc44 CVE-2026-7100 2:9.1.1-1.fc44 FEDORA-11 High",
				"vim-plugin 1.0-1.fc44 CVE-2026-7200 2:9.1.2-1.fc44 FEDORA-12 High",
			},
		},
		{
			name:     "builds of another release show that a package has an epoch",
			pkgs:     []inventory.Package{pkg("bind-libs", "9.18.49-1.fc44", "bind-9.18.49-1.fc44.src.rpm", &thirtyTwo)},
			wantMiss: []string{"bind-libs 32:9.18.49-1.fc44 CVE-2026-9100 32:9.18.51-12.fc44 FEDORA-13 High"},
		},
		{
			name:     "an update without a CVE is reported by its id",
			pkgs:     []inventory.Package{pkg("zlib", "1.3.1-4.fc44", "zlib-1.3.1-4.fc44.src.rpm", nil)},
			wantMiss: []string{"zlib 1.3.1-4.fc44 FEDORA-4 1.3.1-5.fc44 FEDORA-4 Low"},
		},
		{
			name: "other ecosystems, RPMs without a source package and other releases are ignored",
			pkgs: []inventory.Package{
				{Ecosystem: inventory.Python, Name: "curl", Version: "1.0"},
				pkg("gpg-pubkey", "abc-def", "", nil),
				pkg("curl", "8.19.0-0.fc45", "curl-8.19.0-0.fc45.src.rpm", nil),
			},
			wantFixed: []string{
				"curl 8.19.0-0.fc45 CVE-2026-1000 8.18.0-7.fc44 FEDORA-1 High",
				"curl 8.19.0-0.fc45 CVE-2026-2000 8.18.0-9.fc44 FEDORA-2 Medium",
			},
		},
	}
	st := testStore(t)
	seedMatcher(t, st.DB())
	m := NewMatcher(st.DB())
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := m.MatchDetailed(context.Background(), 44, c.pkgs, "worker")
			if err != nil {
				t.Fatalf("MatchDetailed: %v", err)
			}
			if got := describe(res.Missing); !reflect.DeepEqual(got, c.wantMiss) {
				t.Errorf("missing =\n%q\nwant\n%q", got, c.wantMiss)
			}
			if got := describe(res.FixedInInstalled); !reflect.DeepEqual(got, c.wantFixed) {
				t.Errorf("fixed in installed =\n%q\nwant\n%q", got, c.wantFixed)
			}
		})
	}
}

func TestMatchFindingFields(t *testing.T) {
	st := testStore(t)
	seedMatcher(t, st.DB())
	m := NewMatcher(st.DB())
	got, err := m.Match(context.Background(), 44, []inventory.Package{pkg("zlib", "1.3.1-4.fc44", "zlib-1.3.1-4.fc44.src.rpm", nil)}, "gateway")
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	want := []findings.Finding{{
		Location: "gateway", Ecosystem: "rpm", Package: "zlib", Version: "1.3.1-4.fc44", SourcePackage: "zlib",
		ID: "FEDORA-4", Severity: findings.Low, SeverityFrom: "Fedora", FixedIn: "1.3.1-5.fc44", FixState: findings.FixAvailable,
		FixDate: time.Date(2026, 11, 13, 1, 0, 0, 0, time.UTC), Advisory: "FEDORA-4", Matchers: []string{findings.MatcherFedora}, Data: findings.DataFedora,
		Shipped: true, Paths: []string{"/var/lib/rpm/rpmdb.sqlite"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Match =\n%+v\nwant\n%+v", got, want)
	}
}

func TestHasData(t *testing.T) {
	st := testStore(t)
	m := NewMatcher(st.DB())
	ctx := context.Background()
	cases := []struct {
		name    string
		through string
		want    bool
	}{
		{"never synced", "", false},
		{"first sync in progress", "-", false},
		{"first sync complete", "2026-12-08T12:00:00Z", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.through != "" {
				through := c.through
				if through == "-" {
					through = ""
				}
				if _, err := st.DB().Exec(`INSERT OR REPLACE INTO fedora_sync(release, synced_through, run_started, run_since) VALUES (44, ?, '2026-12-08T11:00:00Z', '')`, through); err != nil {
					t.Fatalf("seed sync state: %v", err)
				}
			}
			got, err := m.HasData(ctx, 44)
			if err != nil {
				t.Fatalf("HasData: %v", err)
			}
			if got != c.want {
				t.Errorf("HasData = %v, want %v", got, c.want)
			}
		})
	}
}

// A patch that Fedora names in another release's update of the same build
// counts as fixed in the installed build: nodejs22 22.23.4-5 patched pacote's
// CVE-2026-9496, and only the Fedora 46 update names it.
func TestFixedElsewhere(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	f46 := []bodhiUpdate{
		storedUpdate("FEDORA-46-1", "security", "high", "2026-12-09 01:00:00", "",
			[]bodhiBuild{rpmBuild("nodejs22-22.23.4-5.fc46", 1)}, secBug("CVE-2026-9496 nodejs22: pacote")),
		storedUpdate("FEDORA-46-2", "security", "high", "2026-12-10 01:00:00", "",
			[]bodhiBuild{rpmBuild("nodejs22-22.23.4-7.fc46", 1)}, secBug("CVE-2026-9700 nodejs22: later release")),
		storedUpdate("FEDORA-46-3", "security", "high", "2026-12-10 01:00:00", "",
			[]bodhiBuild{rpmBuild("nodejs22-22.24.0-1.fc46", 1)}, secBug("CVE-2026-9800 nodejs22: other version")),
		storedUpdate("FEDORA-46-4", "security", "high", "2026-12-10 01:00:00", "",
			[]bodhiBuild{rpmBuild("nodejs22-22.23.4-3.fc46", 1)}, secBug("CVE-2026-9900 nodejs22: earlier release")),
	}
	f45 := []bodhiUpdate{
		storedUpdate("FEDORA-45-1", "security", "high", "2026-12-09 01:00:00", "",
			[]bodhiBuild{rpmBuild("nodejs22-22.23.4-5.fc45", 1)}, secBug("CVE-2026-9600 nodejs22: named here")),
	}
	for release, updates := range map[int][]bodhiUpdate{45: f45, 46: f46} {
		tx, err := st.DB().BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := storeUpdates(ctx, tx, release, updates); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	one := 1
	pkgs := []inventory.Package{
		pkg("nodejs22-npm", "10.9.9-1.22.23.4.5.fc45", "nodejs22-22.23.4-5.fc45.src.rpm", &one),
		pkg("nodejs22", "22.23.4-5.fc45", "nodejs22-22.23.4-5.fc45.src.rpm", &one),
		{Ecosystem: inventory.NPM, Name: "pacote", Version: "19.0.2", RPM: "nodejs22-npm"},
	}
	got, err := NewMatcher(st.DB()).FixedElsewhere(ctx, 45, pkgs)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range got {
		ids = append(ids, f.Package+" "+f.ID)
	}
	// Not CVE-2026-9600, named in Fedora 45 itself; not the later release or
	// the other version; nodejs22 owns no language package.
	want := []string{"nodejs22-npm CVE-2026-9496", "nodejs22-npm CVE-2026-9900"}
	sort.Strings(ids)
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("FixedElsewhere = %v, want %v", ids, want)
	}
}
