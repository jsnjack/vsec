package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// A host scan skips the mounts of other machines and of FUSE drivers, which
// /proc/self/mountinfo names with escapes for spaces.
func TestRemoteMounts(t *testing.T) {
	info := `22 1 0:21 /root / rw,relatime shared:1 - btrfs /dev/nvme0n1p6 rw
61 22 0:52 / /mnt/nuc_media rw,relatime shared:30 - nfs4 nuc:/media rw
62 22 0:53 / /var/lib/lxcfs rw,nosuid shared:31 - fuse.lxcfs lxcfs rw
63 22 0:54 / /run/user/1000/My\040Drive rw shared:32 - fuse.rclone gdrive: rw
64 22 0:55 / /tmp rw shared:33 - tmpfs tmpfs rw
`
	got := strings.Join(remoteMounts(info), ",")
	if got != "/mnt/nuc_media,/var/lib/lxcfs,/run/user/1000/My Drive" {
		t.Errorf("remote mounts %q", got)
	}
}

func kernelRPM(version string) inventory.Package {
	return inventory.Package{Ecosystem: inventory.RPM, Name: "kernel-core", Version: version, SourceRPM: "kernel-" + version + ".src.rpm"}
}

// Of the kernels dnf keeps installed, only the one uname -r names runs, and a
// newer one installed needs a reboot.
func TestKernelVersions(t *testing.T) {
	pkgs := []inventory.Package{kernelRPM("7.3.4-300.fc45"), kernelRPM("7.3.10-300.fc45"), kernelRPM("7.3.6-300.fc45"),
		{Ecosystem: inventory.RPM, Name: "kernel-headers", Version: "7.3.0-300.fc45", SourceRPM: "kernel-headers-7.3.0-300.fc45.src.rpm"}}
	running, newest := kernelVersions("7.3.6-300.fc45.x86_64", pkgs)
	if running != "7.3.6-300.fc45" || newest != "7.3.10-300.fc45" {
		t.Errorf("running %q, newest %q; want 7.3.6 and 7.3.10, compared as RPM versions", running, newest)
	}
	for _, c := range []struct {
		v, uname string
		want     bool
	}{
		{"7.3.6-300.fc45", "7.3.6-300.fc45.x86_64", true},
		{"7.3.6-300.fc45", "7.3.6-300.fc45.x86_64+debug", true},
		{"7.3.6-30.fc45", "7.3.6-300.fc45.x86_64", false},
	} {
		if got := runs(c.v, c.uname); got != c.want {
			t.Errorf("runs(%q, %q) = %v", c.v, c.uname, got)
		}
	}
}

// Findings in packages that are on the host but not used are labelled, not
// open: kernels that do not run, a directory an RPM upgrade moved aside, and
// the site-packages of a Python the host no longer has.
func TestLabelHost(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr/bin/python3.15"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	open := func(f findings.Finding) findings.Finding { f.Shipped = true; return f }
	list := []findings.Finding{
		open(findings.Finding{Ecosystem: "rpm", Package: "kernel-core", SourcePackage: "kernel", Version: "7.3.4-300.fc45", ID: "FEDORA-1"}),
		open(findings.Finding{Ecosystem: "rpm", Package: "kernel-core", SourcePackage: "kernel", Version: "7.3.6-300.fc45", ID: "FEDORA-1"}),
		open(findings.Finding{Ecosystem: "npm", Package: "tar", ID: "GHSA-1", Paths: []string{"/usr/lib/node_modules.rpmmoved/npm/node_modules/tar/package.json"}}),
		open(findings.Finding{Ecosystem: "python", Package: "certifi", ID: "GHSA-2", Paths: []string{"/usr/local/lib/python3.12/site-packages/certifi-2023.7.22.dist-info/METADATA", "/usr/local/lib/python3.12/site-packages/certifi-2023.7.22.dist-info/RECORD"}}),
		open(findings.Finding{Ecosystem: "python", Package: "requests", ID: "GHSA-3", Paths: []string{"/usr/local/lib/python3.15/site-packages/requests-2.31.0.dist-info/METADATA"}}),
		open(findings.Finding{Ecosystem: "python", Package: "mixed", ID: "GHSA-4", Paths: []string{"/usr/local/lib/python3.12/site-packages/m/METADATA", "/opt/app/m/METADATA"}}),
	}
	notes := labelHost(list, hostFacts{Kernel: "7.3.6-300.fc45.x86_64"}, root)
	want := []string{
		"installed, not running: kernel 7.3.6-300.fc45.x86_64 runs",
		"",
		"/usr/lib/node_modules.rpmmoved was left behind by an RPM upgrade",
		"the host has no python3.12 to load /usr/local/lib/python3.12",
		"", // python3.15 is installed
		"", // one of its files is outside the leftover directory
	}
	for i, f := range list {
		if f.Unused != want[i] {
			t.Errorf("%s %s: unused %q, want %q", f.Package, f.Version, f.Unused, want[i])
		}
	}
	if len(notes) != 3 || !strings.HasPrefix(notes[0], "1 finding labelled not used: installed, not running") {
		t.Errorf("notes %q", notes)
	}
}

// The hint counts the open RPM findings dnf upgrade fixes, and says when the
// kernel needs a reboot.
func TestUpgradeHint(t *testing.T) {
	fixed := func(pkg, source string) findings.Finding {
		return findings.Finding{Ecosystem: "rpm", Package: pkg, SourcePackage: source, Shipped: true, FixState: findings.FixAvailable, FixedIn: "2"}
	}
	list := []findings.Finding{fixed("curl", "curl"), fixed("libcurl", "curl"), fixed("curl", "curl"), fixed("kernel-core", "kernel"),
		{Ecosystem: "rpm", Package: "expat", Shipped: true, FixState: findings.FixNone},
		{Ecosystem: "go", Package: "golang.org/x/net", Shipped: true, FixState: findings.FixAvailable}}
	got := upgradeHint(inventory.Distro{ID: "fedora", Version: "45"}, list)
	if got != "sudo dnf upgrade --refresh fixes 4 open findings in 3 packages, then reboot into the new kernel" {
		t.Errorf("hint %q", got)
	}
	if got := upgradeHint(inventory.Distro{ID: "debian"}, list); got != "" {
		t.Errorf("hint on Debian %q, want none", got)
	}
}

// Syft's relative paths and govulncheck's absolute ones name a binary once.
func TestAbsolutePaths(t *testing.T) {
	list := []findings.Finding{{Paths: []string{"usr/local/bin/k6", "/usr/local/bin/k6", "usr/bin/a"}}}
	absolutePaths(list)
	if got := strings.Join(list[0].Paths, ","); got != "/usr/bin/a,/usr/local/bin/k6" {
		t.Errorf("paths %q", got)
	}
}
