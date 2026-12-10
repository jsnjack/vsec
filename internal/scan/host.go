package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/report"
)

// hostExcludes are the parts of a host that are not its installed software:
// home directories with their clones and node_modules, the layers of container
// images, Flatpak runtimes, disks of virtual machines, caches, logs and mounts
// of other disks. Syft already skips /proc, /sys, /dev and tmpfs mounts.
var hostExcludes = []string{
	"./home", "./root", "./var/home", "./var/roothome",
	"./var/lib/containers", "./var/lib/docker", "./var/lib/flatpak", "./var/lib/libvirt",
	"./var/lib/incus", "./var/lib/lxd", "./var/lib/snapd", "./snap", "./nix",
	"./var/cache", "./var/log", "./var/tmp", "./tmp",
	"./sysroot", "./ostree", "./mnt", "./media", "./run/media",
}

// remoteFS are the types of file systems that hold another machine's files or
// answer slowly: a host scan skips where they are mounted.
var remoteFS = []string{"nfs", "nfs4", "cifs", "smb3", "smbfs", "sshfs", "9p", "afs", "ceph", "glusterfs", "davfs", "autofs"}

// dnfFamily are the distributions whose packages dnf upgrades.
var dnfFamily = []string{"fedora", "rhel", "centos", "almalinux", "rocky"}

// hostFacts are what a host scan knows about the running system besides its
// packages.
type hostFacts struct {
	Name      string // host name
	Kernel    string // the running kernel, as uname -r gives it
	Container bool   // vsec runs in a container, such as a toolbox
	Flatpaks  int    // Flatpak apps, which the scan does not read
}

func readHostFacts(root string) hostFacts {
	f := hostFacts{Name: "host"}
	if name, err := os.Hostname(); err == nil && name != "" {
		f.Name = name
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		f.Kernel = unix.ByteSliceToString(u.Release[:])
	}
	for _, p := range []string{"run/.containerenv", "run/.toolboxenv"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			f.Container = true
		}
	}
	for _, dir := range []string{"var/lib/flatpak/app"} {
		if entries, err := os.ReadDir(filepath.Join(root, dir)); err == nil {
			f.Flatpaks += len(entries)
		}
	}
	return f
}

// scanHost scans the running system, whose root is root. Nothing is saved: a
// host changes with every upgrade.
func scanHost(ctx context.Context, env *Env, d *Data, root string) (*Outcome, error) {
	facts := readHostFacts(root)
	task := env.Display.Task("host", "Host "+facts.Name)
	exclude := slices.Clone(hostExcludes)
	if data, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		for _, m := range remoteMounts(string(data)) {
			if rel, err := filepath.Rel(root, m); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
				exclude = append(exclude, "./"+globMeta.ReplaceAllString(filepath.ToSlash(rel), `\$0`))
			}
		}
	}
	var skipped []string
	for _, p := range shownPaths("/", exclude) {
		if _, err := os.Lstat(filepath.Join(root, p)); err == nil {
			skipped = append(skipped, p)
		}
	}
	h, err := engine.CatalogHost(ctx, root, exclude, env.Version, task.Status)
	if err != nil {
		task.Fail(err, "")
		return nil, err
	}
	u, err := unitFromSBOM(h.SBOM, facts.Name)
	if err != nil {
		return nil, err
	}
	u.Kind = inventory.KindHost
	for _, b := range h.GoBinaries {
		u.GoFiles = append(u.GoFiles, goFile{File: b, Path: b})
	}
	rpms := 0
	for _, p := range u.Packages {
		if p.Ecosystem == inventory.RPM {
			rpms++
		}
	}
	distro := strings.TrimSpace(u.Distro.ID + " " + u.Distro.Version)
	parts := []string{display.Plural(rpms, "RPMs"), display.Plural(len(h.GoBinaries), "Go binaries")}
	if len(h.Unpackaged) > 0 {
		parts[1] += fmt.Sprintf(", %s not from an RPM", display.Count(len(h.Unpackaged)))
	}
	if distro != "" {
		parts = append([]string{distro}, parts...)
	}
	task.Done(strings.Join(parts, " · "), "distro", distro, "kernel", facts.Kernel, "rpms", rpms, "go_binaries", len(h.GoBinaries),
		"unpackaged", len(h.Unpackaged), "duplicates", h.Duplicates)

	out := &Outcome{Title: facts.Name, Policy: env.Config.Policy(),
		Roots: []report.Root{{Location: u.Location, Kind: inventory.KindHost, Read: root, Skipped: skipped}}}
	if distro != "" {
		out.Details = append(out.Details, distro)
	}
	if facts.Kernel != "" {
		out.Details = append(out.Details, "kernel "+facts.Kernel)
	}
	out.Details = append(out.Details, "not saved")
	out.warn(hostNotes(root, facts, h, u.Packages)...)
	if err := matchUnsaved(ctx, env, d, u, out); err != nil {
		return nil, err
	}
	absolutePaths(out.Findings)
	out.warn(labelHost(out.Findings, facts, root)...)
	if hint := upgradeHint(u.Distro, out.Findings); hint != "" {
		out.Hints = append(out.Hints, hint)
	}
	return out, nil
}

// absolutePaths writes the paths of findings as absolute paths, once each:
// Syft gives usr/bin/podman for /usr/bin/podman, which govulncheck names in
// full, and a finding both report would list the binary twice.
func absolutePaths(list []findings.Finding) {
	for i := range list {
		paths := make([]string, 0, len(list[i].Paths))
		for _, p := range list[i].Paths {
			paths = append(paths, "/"+strings.TrimPrefix(p, "/"))
		}
		slices.Sort(paths)
		list[i].Paths = slices.Compact(paths)
	}
}

// remoteMounts lists the mount points of remote and FUSE file systems in the
// contents of /proc/self/mountinfo.
func remoteMounts(mountinfo string) []string {
	var out []string
	for _, line := range strings.Split(mountinfo, "\n") {
		before, after, ok := strings.Cut(line, " - ")
		fields, typ := strings.Fields(before), strings.Fields(after)
		if !ok || len(fields) < 5 || len(typ) == 0 {
			continue
		}
		if t := typ[0]; slices.Contains(remoteFS, t) || strings.HasPrefix(t, "fuse.") {
			out = append(out, unescapeMount(fields[4]))
		}
	}
	return out
}

// unescapeMount decodes the octal escapes of a mountinfo path, such as \040 for
// a space.
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// hostNotes are the warnings about what a host scan did not read.
func hostNotes(root string, facts hostFacts, h *engine.Host, pkgs []inventory.Package) []string {
	var notes []string
	if facts.Container {
		notes = append(notes, "vsec runs in a container, such as a toolbox: / is the container's file system, and the host's is at /run/host")
	}
	for _, k := range h.Kernels {
		notes = append(notes, k+": a kernel image no RPM owns; vsec does not match kernel images")
	}
	if running, newest := kernelVersions(facts.Kernel, pkgs); newest != "" && newest != running {
		notes = append(notes, fmt.Sprintf("kernel %s is installed, but %s runs: reboot to use it", newest, facts.Kernel))
	}
	if facts.Flatpaks > 0 {
		notes = append(notes, fmt.Sprintf("not checked: %s, which vsec does not read", display.Plural(facts.Flatpaks, "Flatpak apps")))
	}
	for _, dir := range homePathDirs(root) {
		notes = append(notes, fmt.Sprintf("not checked: %s is on $PATH and holds %s; scan it with vsec %s", tildePath(dir.path), display.Plural(dir.files, "files"), tildePath(dir.path)))
	}
	return notes
}

// kernelVersions returns the version-release of the kernel RPM that runs and
// of the newest one installed, or "" for one it cannot tell.
func kernelVersions(uname string, pkgs []inventory.Package) (running, newest string) {
	var best fedora.EVR
	for _, p := range pkgs {
		name, evr, err := fedora.ParseSourceRPM(p.SourceRPM)
		if p.Ecosystem != inventory.RPM || err != nil || name != "kernel" {
			continue
		}
		if p.Epoch != nil {
			evr.Epoch = *p.Epoch
		}
		if runs(evr.Version+"-"+evr.Release, uname) {
			running = evr.String()
		}
		if newest == "" || fedora.CompareEVR(evr, best) > 0 {
			best, newest = evr, evr.String()
		}
	}
	return running, newest
}

// runs reports whether the kernel RPM version-release v is the kernel uname -r
// names, such as 7.3.6-300.fc45 for 7.3.6-300.fc45.x86_64.
func runs(v, uname string) bool {
	return uname == v || strings.HasPrefix(uname, v+".") || strings.HasPrefix(uname, v+"+")
}

type pathDir struct {
	path  string
	files int
}

// homePathDirs lists the directories on $PATH in a home directory, which a host
// scan skips, with the files each holds.
func homePathDirs(root string) []pathDir {
	if root != "/" {
		return nil
	}
	home, _ := os.UserHomeDir()
	var out []pathDir
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = filepath.Clean(dir)
		inHome := home != "" && strings.HasPrefix(dir, home+"/")
		for _, top := range []string{"/home/", "/root/", "/var/home/"} {
			inHome = inHome || strings.HasPrefix(dir, top)
		}
		if !inHome || slices.ContainsFunc(out, func(p pathDir) bool { return p.path == dir }) {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		n := 0
		for _, e := range entries {
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
				n++
			}
		}
		if n > 0 {
			out = append(out, pathDir{path: dir, files: n})
		}
	}
	return out
}

// pythonLib finds the Python version of a path in a site-packages directory,
// such as 3.12 in usr/local/lib/python3.12/site-packages/certifi/__init__.py.
var pythonLib = regexp.MustCompile(`^/(?:usr/local|usr)/lib(?:64)?/python(\d+\.\d+)/`)

// labelHost labels the findings in packages that are on the host but not used:
// those of installed kernels that do not run, of directories an RPM upgrade
// moved aside (name.rpmmoved), and of site-packages of a Python version the
// host has no interpreter for. It returns a warning for each.
func labelHost(list []findings.Finding, facts hostFacts, root string) []string {
	counts := map[string]int{}
	var order []string
	note := func(reason string) {
		if counts[reason] == 0 {
			order = append(order, reason)
		}
		counts[reason]++
	}
	interpreter := map[string]bool{}
	hasPython := func(v string) bool {
		ok, seen := interpreter[v]
		if !seen {
			for _, dir := range []string{"usr/bin", "usr/local/bin"} {
				if _, err := os.Stat(filepath.Join(root, dir, "python"+v)); err == nil {
					ok = true
				}
			}
			interpreter[v] = ok
		}
		return ok
	}
	for i := range list {
		f := &list[i]
		if !f.Open() {
			continue
		}
		if f.Ecosystem == inventory.RPM && f.SourcePackage == "kernel" && facts.Kernel != "" && !runs(strings.TrimPrefix(f.Version, "0:"), facts.Kernel) {
			f.Unused = "installed, not running: kernel " + facts.Kernel + " runs"
			note(f.Unused)
			continue
		}
		if reason := leftover(f.Paths, hasPython); reason != "" {
			f.Unused = reason
			note(reason)
		}
	}
	var out []string
	for _, reason := range order {
		out = append(out, fmt.Sprintf("%s labelled not used: %s", display.Plural(counts[reason], "findings"), reason))
	}
	return out
}

// leftover says why every path in paths, all absolute, is in a directory
// nothing uses, or "" when one of them may be used.
func leftover(paths []string, hasPython func(string) bool) string {
	reason := ""
	for _, p := range paths {
		var r string
		if dir, _, ok := strings.Cut(p, ".rpmmoved/"); ok {
			r = dir + ".rpmmoved was left behind by an RPM upgrade"
		} else if m := pythonLib.FindStringSubmatch(p); m != nil && !hasPython(m[1]) {
			r = "the host has no python" + m[1] + " to load " + strings.TrimSuffix(m[0], "/")
		}
		if r == "" || (reason != "" && r != reason) {
			return ""
		}
		reason = r
	}
	return reason
}

// upgradeHint says how many open findings dnf upgrade fixes, on a distribution
// whose packages dnf installs.
func upgradeHint(d inventory.Distro, list []findings.Finding) string {
	if !slices.Contains(dnfFamily, d.ID) {
		return ""
	}
	n, kernel := 0, false
	pkgs := map[string]bool{}
	for _, f := range list {
		if f.Ecosystem != inventory.RPM || !f.Open() || f.FixState != findings.FixAvailable {
			continue
		}
		n++
		pkgs[f.Package] = true
		kernel = kernel || f.SourcePackage == "kernel"
	}
	if n == 0 {
		return ""
	}
	hint := fmt.Sprintf("sudo dnf upgrade --refresh fixes %s in %s", display.Plural(n, "open findings"), display.Plural(len(pkgs), "packages"))
	if kernel {
		hint += ", then reboot into the new kernel"
	}
	return hint
}
