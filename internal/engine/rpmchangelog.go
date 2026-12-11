package engine

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"

	_ "github.com/glebarez/go-sqlite" // the SQLite driver Grype and the store use
)

// changelogCVE matches a CVE id in an RPM changelog.
var changelogCVE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// RPM header tags and types (rpmtag.h).
const (
	tagName          = 1000
	tagChangelogText = 1082
	typeString       = 6
	typeStringArray  = 8
)

// opener opens a file of a catalogued source by the path Syft gives it.
type opener func(path string) (io.ReadCloser, error)

// rpmChangelogs returns the CVE ids that each RPM's changelog names, for the
// RPMs that own language packages. Fedora patches a CVE in a package an RPM
// installs or bundles and keeps its version, and often names the CVE only in
// the changelog: python3-pillow 12.3.0-6 "Backport fix for CVE-2026-112403",
// which no Fedora update names. Syft does not read changelogs, so the RPM
// databases Syft read are read again here; only SQLite databases, Fedora's
// format since Fedora 33. An RPM's own vulnerabilities are left to Fedora's
// data: a changelog can name a CVE it does not fix.
func rpmChangelogs(ctx context.Context, s *sbom.SBOM, open opener) (map[string][]string, error) {
	owners := map[string]bool{}
	for _, name := range rpmOwners(s) {
		owners[name] = true
	}
	if len(owners) == 0 {
		return nil, nil
	}
	var dbs []string
	for p := range s.Artifacts.Packages.Enumerate(syftpkg.RpmPkg) {
		if !owners[p.Name] {
			continue
		}
		for _, loc := range p.Locations.ToSlice() {
			if strings.HasSuffix(loc.RealPath, ".sqlite") && !slices.Contains(dbs, loc.RealPath) {
				dbs = append(dbs, loc.RealPath)
			}
		}
	}
	out := map[string][]string{}
	for _, db := range dbs {
		if err := readChangelogs(ctx, db, open, owners, out); err != nil {
			return nil, fmt.Errorf("read RPM changelogs in %s: %w", db, err)
		}
	}
	for name, ids := range out {
		slices.Sort(ids)
		out[name] = slices.Compact(ids)
	}
	return out, nil
}

// rpmOwners names the RPM that owns each language package's files; of several,
// the first by name, so that a report does not change between runs.
func rpmOwners(s *sbom.SBOM) map[artifact.ID]string {
	owned := map[artifact.ID]string{}
	for _, rel := range s.Relationships {
		if rel.Type != artifact.OwnershipByFileOverlapRelationship {
			continue
		}
		parent, ok := rel.From.(syftpkg.Package)
		if !ok || parent.Type != syftpkg.RpmPkg {
			continue
		}
		if child, ok := rel.To.(syftpkg.Package); ok && child.Type != syftpkg.RpmPkg {
			if name := owned[child.ID()]; name == "" || parent.Name < name {
				owned[child.ID()] = parent.Name
			}
		}
	}
	return owned
}

// readChangelogs copies the RPM database db, with its write-ahead log when
// there is one, and adds the CVE ids each owner's changelog names to out.
func readChangelogs(ctx context.Context, db string, open opener, owners map[string]bool, out map[string][]string) error {
	dir, err := os.MkdirTemp("", "vsec-rpmdb-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			traceErr("remove RPM database copy", err)
		}
	}()
	file := filepath.Join(dir, path.Base(db))
	if err := copyOut(open, db, file); err != nil {
		return err
	}
	if err := copyOut(open, db+"-wal", file+"-wal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	conn, err := sql.Open("sqlite", "file:"+file)
	if err != nil {
		return err
	}
	defer closeLogged(conn)
	rows, err := conn.QueryContext(ctx, `SELECT blob FROM Packages`)
	if err != nil {
		return err
	}
	defer closeLogged(rows)
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return err
		}
		name, texts, err := rpmHeader(blob)
		if err != nil {
			return err
		}
		if !owners[name] {
			continue
		}
		for _, t := range texts {
			if ids := changelogCVE.FindAllString(t, -1); len(ids) > 0 {
				out[name] = append(out[name], ids...)
			}
		}
	}
	return rows.Err()
}

// resolverOpener opens files through a source's file resolver.
func resolverOpener(r file.Resolver) opener {
	return func(p string) (io.ReadCloser, error) {
		locs, err := r.FilesByPath(p)
		if err != nil {
			return nil, err
		}
		if len(locs) == 0 {
			return nil, fmt.Errorf("%s: %w", p, os.ErrNotExist)
		}
		return r.FileContentsByLocation(locs[0])
	}
}

// copyOut copies the file at p of a source to dst; os.ErrNotExist when the
// source has no such file.
func copyOut(open opener, p, dst string) error {
	rc, err := open(p)
	if err != nil {
		return err
	}
	return writeFile(dst, rc)
}

// rpmHeader reads the name and the changelog texts of an RPM header as the
// RPM database stores it: the number of index entries and the size of the
// data, both 32-bit big-endian, then 16 bytes per entry (tag, type, offset,
// count) and the data.
func rpmHeader(blob []byte) (string, []string, error) {
	if len(blob) < 8 {
		return "", nil, errors.New("RPM header too short")
	}
	il, dl := int(binary.BigEndian.Uint32(blob[0:4])), int(binary.BigEndian.Uint32(blob[4:8]))
	start := 8 + 16*il
	if il <= 0 || il > 1<<16 || dl < 0 || start+dl > len(blob) {
		return "", nil, fmt.Errorf("RPM header of %d entries and %d bytes does not fit in %d bytes", il, dl, len(blob))
	}
	data := blob[start : start+dl]
	var name string
	var texts []string
	for i := range il {
		e := blob[8+16*i : 8+16*(i+1)]
		tag, typ := binary.BigEndian.Uint32(e[0:4]), binary.BigEndian.Uint32(e[4:8])
		off, count := int(int32(binary.BigEndian.Uint32(e[8:12]))), int(binary.BigEndian.Uint32(e[12:16]))
		switch {
		case tag == tagName && typ == typeString:
			if s := cStrings(data, off, 1); len(s) == 1 {
				name = s[0]
			}
		case tag == tagChangelogText && typ == typeStringArray:
			texts = cStrings(data, off, count)
		}
	}
	if name == "" {
		return "", nil, errors.New("RPM header without a name")
	}
	return name, texts, nil
}

// cStrings reads up to count NUL-terminated strings from data at off.
func cStrings(data []byte, off, count int) []string {
	var out []string
	for range count {
		if off < 0 || off >= len(data) {
			break
		}
		end := slices.Index(data[off:], 0)
		if end < 0 {
			break
		}
		out = append(out, string(data[off:off+end]))
		off += end + 1
	}
	return out
}
