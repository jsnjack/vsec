package engine

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// header builds an RPM header blob with a name and changelog texts.
func header(name string, texts ...string) []byte {
	var data bytes.Buffer
	type entry struct{ tag, typ, off, count uint32 }
	var entries []entry
	entries = append(entries, entry{tagName, typeString, uint32(data.Len()), 1})
	data.WriteString(name + "\x00")
	if len(texts) > 0 {
		entries = append(entries, entry{tagChangelogText, typeStringArray, uint32(data.Len()), uint32(len(texts))})
		for _, t := range texts {
			data.WriteString(t + "\x00")
		}
	}
	var b bytes.Buffer
	for _, v := range []uint32{uint32(len(entries)), uint32(data.Len())} {
		_ = binary.Write(&b, binary.BigEndian, v)
	}
	for _, e := range entries {
		_ = binary.Write(&b, binary.BigEndian, e)
	}
	b.Write(data.Bytes())
	return b.Bytes()
}

func TestRPMHeader(t *testing.T) {
	name, texts, err := rpmHeader(header("python3-pillow", "- Backport fixes for CVE-2026-112899 and CVE-2026-112902", "- Rebuilt"))
	if err != nil {
		t.Fatal(err)
	}
	if name != "python3-pillow" || !reflect.DeepEqual(texts, []string{"- Backport fixes for CVE-2026-112899 and CVE-2026-112902", "- Rebuilt"}) {
		t.Errorf("rpmHeader = %q, %q", name, texts)
	}
	for _, bad := range [][]byte{nil, {0, 0, 0, 1}, {0, 0, 0, 9, 0, 0, 0, 0}, header("")} {
		if _, _, err := rpmHeader(bad); err == nil {
			t.Errorf("rpmHeader(%x) gave no error", bad)
		}
	}
}

// The changelogs of the RPMs that own language packages are read from the
// RPM database, with the CVE ids they name, sorted and once each.
func TestReadChangelogs(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "rpmdb.sqlite")
	db, err := sql.Open("sqlite", "file:"+dbFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, h := range [][]byte{
		header("nodejs22-npm", "- Backport pacote fix for CVE-2026-9496", "- Update to 22.23.4 (CVE-2026-9496, CVE-2026-102276)"),
		header("curl", "- fix CVE-2026-1000"),
		header("python3-pillow"),
	} {
		if _, err := db.Exec(`INSERT INTO Packages (blob) VALUES (?)`, h); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	open := func(p string) (io.ReadCloser, error) { return os.Open(filepath.Join(dir, filepath.Base(p))) }
	out := map[string][]string{}
	owners := map[string]bool{"nodejs22-npm": true, "python3-pillow": true}
	if err := readChangelogs(context.Background(), "/usr/lib/sysimage/rpm/rpmdb.sqlite", open, owners, out); err != nil {
		t.Fatal(err)
	}
	// curl owns no language package; python3-pillow names no CVE.
	want := map[string][]string{"nodejs22-npm": {"CVE-2026-9496", "CVE-2026-9496", "CVE-2026-102276"}}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("readChangelogs = %v, want %v", out, want)
	}
}
