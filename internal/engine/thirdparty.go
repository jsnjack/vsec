package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/binary"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/jsnjack/vsec/internal/inventory"
)

// osRelease is where the distribution names itself; the RPM that owns it
// is the distribution's own.
var osRelease = []string{"/etc/os-release", "/usr/lib/os-release"}

// thirdPartyRPMs returns the vendor of the distribution's own RPMs and the
// RPMs of s that another vendor, or none, built: an RPM a product builds
// from upstream sources, or one from a third-party repository. The
// distribution's vendor is that of the RPM that owns os-release, or else
// the vendor most RPMs share. Without either, as for an image without RPMs,
// it returns none.
func thirdPartyRPMs(s *sbom.SBOM) (string, []syftpkg.Package) {
	var rpms []syftpkg.Package
	counts := map[string]int{}
	vendor := ""
	for p := range s.Artifacts.Packages.Enumerate(syftpkg.RpmPkg) {
		m, ok := p.Metadata.(syftpkg.RpmDBEntry)
		if !ok || p.Name == "gpg-pubkey" {
			continue
		}
		rpms = append(rpms, p)
		counts[m.Vendor]++
		for _, f := range m.Files {
			if slices.Contains(osRelease, f.Path) && m.Vendor != "" {
				vendor = m.Vendor
			}
		}
	}
	if vendor == "" {
		for v, n := range counts {
			if v != "" && n*2 > len(rpms) {
				vendor = v
			}
		}
	}
	if vendor == "" {
		return "", nil
	}
	var out []syftpkg.Package
	for _, p := range rpms {
		if p.Metadata.(syftpkg.RpmDBEntry).Vendor != vendor {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b syftpkg.Package) int { return strings.Compare(a.Name, b.Name) })
	return vendor, out
}

// ThirdParty returns the RPMs the distribution did not build, as a saved
// SBOM lists them: what is inside them is read only from the image
// (ReadSaved), so Inside is empty and Unread set.
func (s *SBOM) ThirdParty() inventory.ThirdParty {
	if s.thirdParty != nil {
		return *s.thirdParty
	}
	vendor, rpms := thirdPartyRPMs(s.s)
	t := inventory.ThirdParty{Vendor: vendor, RPMs: []inventory.ThirdPartyRPM{}, Unread: len(rpms) > 0}
	for _, p := range rpms {
		t.RPMs = append(t.RPMs, thirdPartyRPM(p))
	}
	return t
}

func thirdPartyRPM(p syftpkg.Package) inventory.ThirdPartyRPM {
	m := p.Metadata.(syftpkg.RpmDBEntry)
	return inventory.ThirdPartyRPM{Name: p.Name, Version: m.Version + "-" + m.Release, Vendor: m.Vendor, Inside: []inventory.Identified{}}
}

// rpmPaths writes a path an RPM lists as the paths a resolver may give for
// it: Fedora's RPMs list /usr/bin, but a third-party one may list /bin,
// /sbin or /lib64, which link into /usr, and /usr/sbin, which Fedora 42
// merged into /usr/bin.
func rpmPaths(p string) []string {
	out := []string{p}
	for _, dir := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, dir) {
			out = append(out, "/usr"+p)
		}
	}
	for _, q := range out {
		if rest, ok := strings.CutPrefix(q, "/usr/sbin/"); ok {
			out = append(out, "/usr/bin/"+rest)
		}
	}
	return out
}

// regularFile is the type bits of an RPM file record's mode for a regular file.
const (
	fileType    = 0o170000
	regularFile = 0o100000
)

// identifyThirdParty reads what is inside the RPMs the distribution did not
// build: Syft's binary classifiers, such as the one that reads nginx's
// version from its binary, and vsec's own (identifiers), on the files those
// RPMs own. Syft drops the packages its classifiers find in files an RPM
// owns, which is right for the distribution's RPMs, whose fixes are
// backports that keep the version, and wrong for an RPM nobody backports
// into. classified are the classifiers' packages when the SBOM kept them,
// as a host's does; nil runs the classifiers here, on those files only.
func identifyThirdParty(ctx context.Context, s *sbom.SBOM, resolver file.Resolver, classified []syftpkg.Package) (*inventory.ThirdParty, error) {
	vendor, rpms := thirdPartyRPMs(s)
	t := &inventory.ThirdParty{Vendor: vendor, RPMs: []inventory.ThirdPartyRPM{}}
	if len(rpms) == 0 {
		return t, nil
	}
	owner := map[string]int{} // path → index into t.RPMs
	var files []string        // the regular files they own
	for i, p := range rpms {
		t.RPMs = append(t.RPMs, thirdPartyRPM(p))
		for _, f := range p.Metadata.(syftpkg.RpmDBEntry).Files {
			for _, path := range rpmPaths(f.Path) {
				owner[path] = i
			}
			if f.Mode&fileType == regularFile {
				files = append(files, f.Path)
			}
		}
	}
	ownerOf := func(loc file.Location) (int, bool) {
		for _, p := range []string{loc.RealPath, loc.AccessPath} {
			if p == "" {
				continue
			}
			if i, ok := owner[hostPath(p)]; ok {
				return i, true
			}
		}
		return 0, false
	}
	if classified == nil {
		// The classifiers' errors are about single files, such as a binary
		// cut short; Syft records them as unknowns too, and reads on.
		pkgs, _, err := binary.NewClassifierCataloger(binary.DefaultClassifierCatalogerConfig()).Catalog(ctx, ownedResolver{resolver, ownerOf})
		if err != nil {
			slog.Debug("classify the files of third-party RPMs", "error", err)
		}
		classified = pkgs
	}
	for _, p := range classified {
		for _, loc := range p.Locations.ToSlice() {
			if i, ok := ownerOf(loc); ok {
				addIdentified(&t.RPMs[i], identifiedOf(p, hostPath(loc.RealPath)))
				break
			}
		}
	}
	slices.Sort(files)
	for _, path := range slices.Compact(files) {
		for _, id := range identifiers {
			if !id.file.MatchString(path) {
				continue
			}
			data, err := readOwned(resolver, path)
			if err != nil {
				return nil, err
			}
			for _, in := range id.read(data) {
				in.Paths = []string{path}
				addIdentified(&t.RPMs[owner[path]], in)
			}
		}
	}
	return t, ctx.Err()
}

// ownedResolver gives Syft's classifiers only the files of third-party
// RPMs: they find each file by a glob, which would otherwise read every
// matching file of the image a second time.
type ownedResolver struct {
	file.Resolver
	owned func(file.Location) (int, bool)
}

func (r ownedResolver) FilesByGlob(patterns ...string) ([]file.Location, error) {
	locs, err := r.Resolver.FilesByGlob(patterns...)
	out := locs[:0]
	for _, l := range locs {
		if _, ok := r.owned(l); ok {
			out = append(out, l)
		}
	}
	return out, err
}

// identifiedOf turns a classifier's package into software identified at path.
func identifiedOf(p syftpkg.Package, path string) inventory.Identified {
	in := inventory.Identified{Name: p.Name, Version: p.Version, PURL: p.PURL, Paths: []string{path}, FoundBy: p.FoundBy}
	for _, c := range p.CPEs {
		in.CPEs = append(in.CPEs, c.Attributes.String())
	}
	if m, ok := p.Metadata.(syftpkg.BinarySignature); ok && len(m.Matches) > 0 {
		in.FoundBy = m.Matches[0].Classifier
	}
	return in
}

// addIdentified adds in to what r holds, as one entry with the paths of
// every copy: a symbolic link or a second copy names it again.
func addIdentified(r *inventory.ThirdPartyRPM, in inventory.Identified) {
	for i, have := range r.Inside {
		if have.Name == in.Name && have.Version == in.Version {
			for _, p := range in.Paths {
				if !slices.Contains(have.Paths, p) {
					r.Inside[i].Paths = append(r.Inside[i].Paths, p)
				}
			}
			slices.Sort(r.Inside[i].Paths)
			return
		}
	}
	r.Inside = append(r.Inside, in)
	slices.SortFunc(r.Inside, func(a, b inventory.Identified) int { return strings.Compare(a.Name, b.Name) })
}

// maxIdentified is the most of a file an identifier reads.
const maxIdentified = 256 << 20

// readOwned reads a file of a third-party RPM. A file the RPM lists but the
// image lacks, as a file a later layer deleted, reads as empty.
func readOwned(resolver file.Resolver, path string) ([]byte, error) {
	locs, err := resolver.FilesByPath(path)
	if err != nil {
		return nil, fmt.Errorf("find %s: %w", path, err)
	}
	if len(locs) == 0 {
		return nil, nil
	}
	rc, err := resolver.FileContentsByLocation(locs[0])
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer closeLogged(rc)
	data, err := io.ReadAll(io.LimitReader(rc, maxIdentified))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

// identifier is one of vsec's own classifiers: the files it reads and what
// it finds in them.
type identifier struct {
	file *regexp.Regexp
	read func(data []byte) []inventory.Identified
}

// identifiers read what Syft's classifiers do not: the modules an nginx
// binary was built with, and LuaJIT.
var identifiers = []identifier{
	{regexp.MustCompile(`/nginx$`), nginxModules},
	{regexp.MustCompile(`(/bin/luajit[^/]*|/libluajit-[^/]*\.so[^/]*)$`), luaJIT},
}

// nginxConfigure finds the configure arguments an nginx binary keeps for
// nginx -V, and a module added from a directory in them.
var (
	nginxConfigure = regexp.MustCompile(`configure arguments: ([^\x00\n]*)`)
	nginxModule    = regexp.MustCompile(`--add-(?:dynamic-)?module=(\S+)`)
	// versionedDir is a source directory named after a release, such as
	// lua-nginx-module-0.10.29 or ngx_http_redis-0.4.1-cmm.
	versionedDir = regexp.MustCompile(`^(.+?)-v?(\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?)$`)
)

// nginxModuleCPEs are the CPEs NVD's data names nginx modules by. Any other
// module is looked up by its name under any vendor, so a record NVD adds
// for it later matches.
var nginxModuleCPEs = map[string][]string{
	"njs":              {"cpe:2.3:a:f5:njs", "cpe:2.3:a:nginx:njs"},
	"lua-nginx-module": {"cpe:2.3:a:openresty:lua-nginx-module"},
}

// nginxModules reads the modules an nginx binary was built with from its
// configure arguments, where each is named by its source directory, such as
// --add-dynamic-module=…/njs-1.0.2/nginx. A module built from a directory
// without a version, as from a git checkout, is not identified.
func nginxModules(data []byte) []inventory.Identified {
	m := nginxConfigure.FindSubmatch(data)
	if m == nil {
		return nil
	}
	var out []inventory.Identified
	for _, arg := range nginxModule.FindAllStringSubmatch(string(m[1]), -1) {
		dir := strings.TrimSuffix(strings.Trim(arg[1], `'"`), "/")
		// njs keeps its nginx module in a subdirectory: njs-1.0.2/nginx.
		if path.Base(dir) == "nginx" {
			dir = path.Dir(dir)
		}
		v := versionedDir.FindStringSubmatch(path.Base(dir))
		if v == nil {
			continue
		}
		in := inventory.Identified{Name: v[1], Version: v[2], PURL: "pkg:generic/" + v[1] + "@" + v[2], FoundBy: "vsec-nginx-module"}
		for _, c := range nginxModuleCPEs[v[1]] {
			in.CPEs = append(in.CPEs, cpeWithVersion(c, v[2]))
		}
		if len(in.CPEs) == 0 {
			in.CPEs = []string{cpeWithVersion("cpe:2.3:a:*:"+cpeProduct(v[1]), v[2])}
		}
		out = append(out, in)
	}
	return out
}

// luaJITVersion finds the version LuaJIT's library and binary name, such as
// "LuaJIT 2.1.1792727891": since 2023 the last number of a 2.1 build is the
// time of its last commit.
var luaJITVersion = regexp.MustCompile(`LuaJIT (2\.(\d+)\.(\d+))`)

// openRestyMarker is in OpenResty's fork of LuaJIT, luajit2, and not in
// LuaJIT: the thread.exdata API its nginx module uses.
var openRestyMarker = []byte("thread.exdata")

// luaJIT identifies LuaJIT, or OpenResty's fork of it, which NVD names
// apart. The fork's releases are named by date, 2.1-20261023 for a last
// commit on 23 October 2026, and it merges LuaJIT's own fixes, so it gets
// both CPEs, each with its own form of the version: Grype compares the
// version a CPE carries.
func luaJIT(data []byte) []inventory.Identified {
	m := luaJITVersion.FindSubmatch(data)
	if m == nil {
		return nil
	}
	v := string(m[1])
	upstream := cpeWithVersion("cpe:2.3:a:luajit:luajit", v)
	if !bytes.Contains(data, openRestyMarker) {
		return []inventory.Identified{{Name: "luajit", Version: v, PURL: "pkg:generic/luajit@" + v, CPEs: []string{upstream}, FoundBy: "vsec-luajit"}}
	}
	release := v
	if stamp, err := strconv.ParseInt(string(m[3]), 10, 64); err == nil && stamp > 1e9 {
		release = fmt.Sprintf("2.%s-%s", m[2], time.Unix(stamp, 0).UTC().Format("20060102"))
	}
	return []inventory.Identified{{Name: "luajit2", Version: release, PURL: "pkg:generic/openresty/luajit2@" + release,
		CPEs: []string{cpeWithVersion("cpe:2.3:a:openresty:luajit2", release), upstream}, FoundBy: "vsec-luajit"}}
}

// cpeProduct writes a name as a CPE product: lower case, and only the
// characters a CPE allows unescaped.
func cpeProduct(name string) string {
	return cpeUnsafe.ReplaceAllString(strings.ToLower(name), "_")
}

var cpeUnsafe = regexp.MustCompile(`[^a-z0-9._-]`)

// cpeWithVersion completes a CPE prefix such as cpe:2.3:a:f5:njs with a
// version and wildcards.
func cpeWithVersion(prefix, version string) string {
	return prefix + ":" + version + ":*:*:*:*:*:*:*"
}

// Saved is what ReadSaved reads from an image for its saved inventory.
type Saved struct {
	ThirdParty *inventory.ThirdParty // what is inside its third-party RPMs; nil when not asked
	Changelogs map[string][]string   // the CVE ids each RPM's changelog names; nil when not asked
}

// ReadSaved reads from the image what a saved inventory of it lacks, for an
// inventory a vsec saved that did not read it: what is inside its
// third-party RPMs when thirdParty is set, and the CVE ids every RPM's
// changelog names when changelogs is set. s is the inventory's SBOM, which
// lists the RPMs, their files and their databases.
func ReadSaved(ctx context.Context, img v1.Image, ref, digest string, s *SBOM, thirdParty, changelogs bool, status func(string)) (Saved, error) {
	var out Saved
	src, cleanup, err := openImage(ctx, img, ref, digest, status)
	if err != nil {
		return out, err
	}
	defer cleanup()
	defer src.close(ctx)
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		return out, fmt.Errorf("open files of %s: %w", ref, err)
	}
	if thirdParty {
		status("reading third-party RPMs")
		if out.ThirdParty, err = identifyThirdParty(ctx, s.s, resolver, nil); err != nil {
			return out, fmt.Errorf("read the third-party RPMs of %s: %w", ref, err)
		}
	}
	if changelogs {
		status("reading RPM changelogs")
		if out.Changelogs, err = rpmChangelogs(ctx, s.s, resolverOpener(resolver)); err != nil {
			return out, fmt.Errorf("read the RPM changelogs of %s: %w", ref, err)
		}
	}
	return out, nil
}
